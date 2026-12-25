/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.integrity

import dalvik.system.BaseDexClassLoader
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.CancellationException

/**
 * Frame names are observations. Resolving a name cannot identify the original frame's loader.
 * [sharedLibrary] counts resolutions satisfied by a verified `BaseDexClassLoader` shared library
 * loader; [unverifiedOutside] counts resolutions outside the parent chain when shared-library
 * delegation could not be inspected.
 */
internal data class StackAuditResult(
    val resolved: Int = 0,
    val sharedLibrary: Int = 0,
    val unverifiedOutside: Int = 0,
    val foreign: Int = 0,
    val unresolved: Int = 0,
    val restricted: Int = 0,
    val unavailable: Int = 0,
    val emptyStacks: Int = 0,
    val truncated: Boolean = false,
    val unexpectedNativeFrames: Int = 0,
)

internal sealed interface SharedLibraryLookup {
    data object NotApplicable : SharedLibraryLookup
    data class Available(val loaders: List<ClassLoader>) : SharedLibraryLookup
    data object Unavailable : SharedLibraryLookup
}

internal object StackIntegrityGuard {
    // Bound the number of class-loader calls, independently of the number of live threads.
    private const val MAX_NAMES = 512
    private const val MAIN_THREAD_NAME = "main"
    private const val CLASS_LOADER_NAME = "java.lang.ClassLoader"
    private const val LOAD_CLASS_METHOD = "loadClass"
    private val sharedLibraryFields = listOf("sharedLibraryLoaders", "sharedLibraryLoadersAfter")

    private val ignoredPrefixes = listOf(
        "java.", "javax.", "kotlin.", "kotlinx.", "android.", "androidx.", "com.android.",
        "dalvik.", "libcore.", "jdk.", "sun.", "com.sun.",
        "miui.", "com.miui.", "com.samsung.", "com.sec.", "com.oplus.", "com.coloros.",
        "com.huawei.", "com.hihonor.", "org.chromium.", "com.google.android.gms.",
        "com.google.android.webview.",
    )

    private val knownSystemThreadPrefixes = listOf(
        "Binder:", "RenderThread", "hwuiTask", "Finalizer", "ReferenceQueue",
        "HeapTaskDaemon", "Jit thread pool", "DefaultDispatcher-", "OkHttp", "Arch_disk_io",
    )

    private val nonNativePackages = listOf(
        "com.eltavine.duckdetector.core.evidence.",
        "com.eltavine.duckdetector.core.report.",
        "com.eltavine.duckdetector.core.scan.",
        "com.eltavine.duckdetector.core.ui.",
        "com.eltavine.duckdetector.integrity.",
    )

    private data class DelegationGraph(
        val parentChain: Set<ClassLoader>,
        val sharedLibraryLoaders: Set<ClassLoader>,
        val complete: Boolean,
    )

    fun inspectCurrentStack(appClassLoader: ClassLoader): StackAuditResult =
        inspectAllThreadStacks(Thread.getAllStackTraces(), appClassLoader)

    internal fun inspectAllThreadStacks(
        threadStacks: Map<Thread, Array<StackTraceElement>>,
        appClassLoader: ClassLoader,
        sharedLibraryResolver: (ClassLoader) -> SharedLibraryLookup = ::resolveBaseDexSharedLibraryLoaders,
    ): StackAuditResult {
        val delegation = buildDelegationGraph(appClassLoader, sharedLibraryResolver)
        val names = mutableSetOf<String>()
        val seenUnexpectedNative = mutableSetOf<Pair<String, String>>()
        var resolved = 0
        var sharedLibrary = 0
        var unverifiedOutside = 0
        var foreign = 0
        var unresolved = 0
        var restricted = 0
        var unavailable = 0
        var unexpectedNativeFrames = 0

        // Inspect non-system/unknown threads first so injected threads cannot be pushed past MAX_NAMES.
        val (priorityEntries, systemEntries) = threadStacks.entries.partition { (thread, _) ->
            isNonSystemThread(thread.name)
        }
        val orderedEntries = priorityEntries + systemEntries

        var truncated = false
        stacks@ for ((_, frames) in orderedEntries) {
            for (frame in frames) {
                val name = frame.className
                if (isUnexpectedNativeFrame(frame, name) &&
                    seenUnexpectedNative.add(name to frame.methodName)
                ) {
                    unexpectedNativeFrames++
                }
                if (ignoredPrefixes.any(name::startsWith) || "\$Proxy" in name || !names.add(name)) continue
                if (names.size > MAX_NAMES) {
                    truncated = true
                    break@stacks
                }
                try {
                    val loader = Class.forName(name, false, appClassLoader).classLoader
                    when {
                        loader == null || loader in delegation.parentChain -> resolved++
                        loader in delegation.sharedLibraryLoaders -> sharedLibrary++
                        delegation.complete -> foreign++
                        else -> unverifiedOutside++
                    }
                } catch (_: ClassNotFoundException) {
                    unresolved++
                } catch (_: SecurityException) {
                    restricted++
                } catch (_: LinkageError) {
                    unavailable++
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: RuntimeException) {
                    unavailable++
                }
            }
        }
        return StackAuditResult(
            resolved = resolved,
            sharedLibrary = sharedLibrary,
            unverifiedOutside = unverifiedOutside,
            foreign = foreign,
            unresolved = unresolved,
            restricted = restricted,
            unavailable = unavailable,
            emptyStacks = threadStacks.values.count { it.isEmpty() },
            truncated = truncated,
            unexpectedNativeFrames = unexpectedNativeFrames,
        )
    }

    private fun buildDelegationGraph(
        appClassLoader: ClassLoader,
        sharedLibraryResolver: (ClassLoader) -> SharedLibraryLookup,
    ): DelegationGraph {
        val parentChain = identitySet()
        val sharedLoaders = identitySet()
        val visited = identitySet()
        val queue = ArrayDeque<ClassLoader>()
        var complete = true

        generateSequence(appClassLoader) { it.parent }.forEach { loader ->
            parentChain.add(loader)
            if (visited.add(loader)) queue.addLast(loader)
        }
        while (queue.isNotEmpty()) {
            val current = queue.removeFirst()
            when (val lookup = sharedLibraryResolver(current)) {
                SharedLibraryLookup.NotApplicable -> Unit
                SharedLibraryLookup.Unavailable -> complete = false
                is SharedLibraryLookup.Available -> {
                    for (sibling in lookup.loaders) {
                        generateSequence(sibling) { it.parent }.forEach { candidate ->
                            if (candidate !in parentChain) sharedLoaders.add(candidate)
                            if (visited.add(candidate)) queue.addLast(candidate)
                        }
                    }
                }
            }
        }
        return DelegationGraph(parentChain, sharedLoaders, complete)
    }

    /**
     * Reads `BaseDexClassLoader.sharedLibraryLoaders` and `sharedLibraryLoadersAfter` (AOSP
     * `libcore/dalvik/src/main/java/dalvik/system/BaseDexClassLoader.java`) when accessible.
     * Hidden-API restrictions return [SharedLibraryLookup.Unavailable] so ambiguous sibling
     * resolutions stay separate from unexpected loaders.
     */
    private fun resolveBaseDexSharedLibraryLoaders(loader: ClassLoader): SharedLibraryLookup {
        if (loader !is BaseDexClassLoader) return SharedLibraryLookup.NotApplicable
        val discovered = mutableListOf<ClassLoader>()
        return try {
            val baseType = BaseDexClassLoader::class.java
            for (fieldName in sharedLibraryFields) {
                val field = baseType.getDeclaredField(fieldName).apply { isAccessible = true }
                val value = field.get(loader) as? Array<*> ?: continue
                for (entry in value) {
                    if (entry is ClassLoader) discovered += entry
                }
            }
            SharedLibraryLookup.Available(discovered)
        } catch (_: ReflectiveOperationException) {
            SharedLibraryLookup.Unavailable
        } catch (_: SecurityException) {
            SharedLibraryLookup.Unavailable
        }
    }

    private fun identitySet(): MutableSet<ClassLoader> =
        Collections.newSetFromMap(IdentityHashMap())

    private fun isNonSystemThread(threadName: String): Boolean =
        threadName != MAIN_THREAD_NAME && knownSystemThreadPrefixes.none(threadName::startsWith)

    private fun isUnexpectedNativeFrame(frame: StackTraceElement, className: String): Boolean {
        if (!frame.isNativeMethod) return false
        if (nonNativePackages.any(className::startsWith)) return true
        return className == CLASS_LOADER_NAME && frame.methodName == LOAD_CLASS_METHOD
    }
}
