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

import java.util.concurrent.CancellationException

/** Frame names are observations. Resolving a name cannot identify the original frame's loader. */
internal data class StackAuditResult(
    val resolved: Int = 0,
    val foreign: Int = 0,
    val unresolved: Int = 0,
    val restricted: Int = 0,
    val unavailable: Int = 0,
    val emptyStacks: Int = 0,
    val truncated: Boolean = false,
)

internal object StackIntegrityGuard {
    // Bound the number of class-loader calls, independently of the number of live threads.
    private const val MAX_NAMES = 512
    private val ignoredPrefixes = listOf(
        "java.", "javax.", "kotlin.", "kotlinx.", "android.", "androidx.", "com.android.",
        "dalvik.", "libcore.", "jdk.", "sun.", "com.sun.",
    )

    fun inspectCurrentStack(appClassLoader: ClassLoader): StackAuditResult =
        inspectAllThreadStacks(Thread.getAllStackTraces(), appClassLoader)

    internal fun inspectAllThreadStacks(
        threadStacks: Map<Thread, Array<StackTraceElement>>,
        appClassLoader: ClassLoader,
    ): StackAuditResult {
        val allowed = generateSequence(appClassLoader) { it.parent }.toList()
        val names = mutableSetOf<String>()
        var foreign = 0
        var unresolved = 0
        var restricted = 0
        var unavailable = 0
        var resolved = 0

        var truncated = false
        stacks@ for (frames in threadStacks.values) {
            for (frame in frames) {
                val name = frame.className
                if (ignoredPrefixes.any(name::startsWith) || "\$Proxy" in name || !names.add(name)) continue
                if (names.size > MAX_NAMES) {
                    truncated = true
                    break@stacks
                }
                try {
                    val loader = Class.forName(name, false, appClassLoader).classLoader
                    if (loader != null && allowed.none { it === loader }) foreign++ else resolved++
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
            resolved, foreign, unresolved, restricted, unavailable,
            emptyStacks = threadStacks.values.count { it.isEmpty() },
            truncated = truncated,
        )
    }
}
