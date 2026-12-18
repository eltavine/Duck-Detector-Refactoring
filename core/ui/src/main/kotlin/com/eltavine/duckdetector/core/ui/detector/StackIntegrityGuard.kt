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

package com.eltavine.duckdetector.core.ui.detector

internal data class StackAuditResult(
    val isTampered: Boolean,
    val frames: List<String>,
)

/**
 * Inspects the active call stack for frames loaded from foreign or isolated ClassLoaders
 * (e.g., InMemoryDexClassLoader) without relying on hardcoded framework package names.
 *
 * Must only be invoked on detector state publication / probe aggregation paths, never inside
 * Compose drawing or accessibility callbacks.
 */
internal object StackIntegrityGuard {
    private val ignoredPrefixes = listOf(
        "java.",
        "javax.",
        "kotlin.",
        "kotlinx.",
        "android.",
        "androidx.",
        "com.android.",
        "dalvik.",
        "libcore.",
        "jdk.",
        "sun.",
        "com.sun.",
    )

    fun inspectCurrentStack(appClassLoader: ClassLoader): StackAuditResult =
        inspectAllThreadStacks(Thread.getAllStackTraces(), appClassLoader)

    internal fun inspectAllThreadStacks(
        threadStacks: Map<Thread, Array<StackTraceElement>>,
        appClassLoader: ClassLoader,
    ): StackAuditResult {
        val findings = linkedSetOf<String>()
        for ((_, stackTrace) in threadStacks) {
            findings += inspectStackFrames(stackTrace, appClassLoader).frames
        }
        return StackAuditResult(isTampered = findings.isNotEmpty(), frames = findings.toList())
    }

    internal fun inspectStackFrames(
        stackTrace: Array<StackTraceElement>,
        appClassLoader: ClassLoader,
    ): StackAuditResult {
        val allowedLoaders = generateSequence(appClassLoader) { it.parent }.toSet()
        val suspiciousFrames = mutableListOf<String>()

        for (frame in stackTrace) {
            val className = frame.className
            if (ignoredPrefixes.any(className::startsWith) || "\$Proxy" in className) continue

            val loadedClass = runCatching {
                Class.forName(className, false, appClassLoader)
            }.getOrNull()

            when {
                // Cannot be resolved by the app ClassLoader or its parent chain: indicates an
                // isolated dynamic container such as InMemoryDexClassLoader.
                loadedClass == null -> suspiciousFrames += "UNRESOLVABLE:$className"
                loadedClass.classLoader != null && loadedClass.classLoader !in allowedLoaders -> {
                    suspiciousFrames += "FOREIGN_LOADER:${loadedClass.classLoader?.javaClass?.name}:$className"
                }
            }
        }
        return StackAuditResult(isTampered = suspiciousFrames.isNotEmpty(), frames = suspiciousFrames)
    }
}
