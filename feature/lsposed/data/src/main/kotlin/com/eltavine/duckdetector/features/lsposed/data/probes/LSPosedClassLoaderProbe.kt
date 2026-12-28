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

package com.eltavine.duckdetector.features.lsposed.data.probes

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedClassLoaderKind
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedDiscoveredClassLoader
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.localized
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

data class LSPosedClassLoaderProbeResult(
    val signals: List<LSPosedSignal>,
    val hitCount: Int,
    val jvmReachableCount: Int = 0,
    val discoveredLoaders: List<LSPosedDiscoveredClassLoader> = emptyList(),
)

class LSPosedClassLoaderProbe {

    fun run(): LSPosedClassLoaderProbeResult {
        val threadLoaders = runCatching {
            Thread.getAllStackTraces().keys.mapNotNull { thread ->
                runCatching { thread.contextClassLoader }.getOrNull()
            }
        }.getOrElse { emptyList() }
        val systemLoader = runCatching { ClassLoader.getSystemClassLoader() }.getOrNull()

        return evaluate(
            startingLoaders = buildList {
                add(javaClass.classLoader)
                add(Thread.currentThread().contextClassLoader)
                add(systemLoader)
                addAll(threadLoaders)
            },
        )
    }

    internal fun evaluate(
        startingLoaders: List<ClassLoader?>,
        maxDepth: Int = MAX_CHAIN_DEPTH,
    ): LSPosedClassLoaderProbeResult {
        val signals = mutableListOf<LSPosedSignal>()
        val visitedLoaders = linkedSetOf<ClassLoader>()
        val discovered = mutableListOf<LSPosedDiscoveredClassLoader>()
        val suspiciousLoaders = linkedMapOf<String, List<String>>()
        val longestChain = mutableListOf<String>()

        startingLoaders.forEach { startingLoader ->
            var current = startingLoader
            var depth = 0
            val chain = mutableListOf<String>()

            while (current != null && depth < maxDepth) {
                val loaderName = current.javaClass.name
                chain += loaderName
                if (containsFrameworkToken(loaderName)) {
                    suspiciousLoaders.putIfAbsent(loaderName, chain.toList())
                }
                if (visitedLoaders.add(current)) {
                    discovered += LSPosedDiscoveredClassLoader(
                        kind = classifyLoader(loaderName),
                        className = loaderName,
                        chainSummary = "depth=$depth · parent=${current.parent?.let { "present" } ?: "root"}",
                        chainDepth = depth,
                        parentPresent = current.parent != null,
                    )
                }

                current = current.parent
                depth++
            }

            if (chain.size > longestChain.size) {
                longestChain.clear()
                longestChain += chain
            }
        }

        suspiciousLoaders.forEach { (loaderName, chain) ->
            signals += LSPosedSignal(
                id = "classloader_${loaderName.toSignalIdSegment()}",
                probe = LSPosedProbe.CLASS_LOADER,
                label = "ClassLoader token",
                value = "Injected",
                group = LSPosedSignalGroup.RUNTIME,
                severity = LSPosedSignalSeverity.DANGER,
                detail = buildString {
                    appendLine("Suspicious loader: $loaderName")
                    if (chain.isNotEmpty()) {
                        appendLine("Chain:")
                        chain.forEach { name -> appendLine(name) }
                    }
                }.trim(),
                detailMonospace = true,
            ).localized(
                LSPosedCopyKey.SL_CLASSLOADER_TOKEN,
                value = lsposedText(LSPosedCopyKey.SV_INJECTED),
                detail = lsposedText(
                    LSPosedCopyKey.SD_CLASSLOADER_TOKEN,
                    lsposedLiteral(loaderName),
                    lsposedLiteral(chain.joinToString("\n")),
                ),
            )
        }

        if (signals.isEmpty() && longestChain.size > DEEP_CHAIN_THRESHOLD) {
            signals += LSPosedSignal(
                id = "classloader_deep_chain",
                probe = LSPosedProbe.CLASS_LOADER,
                label = "ClassLoader chain",
                value = "Deep",
                group = LSPosedSignalGroup.RUNTIME,
                severity = LSPosedSignalSeverity.WARNING,
                detail = buildString {
                    appendLine("Observed unusually deep ClassLoader chain (${longestChain.size} levels).")
                    longestChain.forEach { name -> appendLine(name) }
                }.trim(),
                detailMonospace = true,
            ).localized(
                LSPosedCopyKey.SL_CLASSLOADER_CHAIN,
                value = lsposedText(LSPosedCopyKey.SV_DEEP),
                detail = lsposedText(
                    LSPosedCopyKey.SD_CLASSLOADER_CHAIN,
                    lsposedLiteral(longestChain.size.toString()),
                    lsposedLiteral(longestChain.joinToString("\n")),
                ),
            )
        }

        return LSPosedClassLoaderProbeResult(
            signals = signals,
            hitCount = signals.size,
            jvmReachableCount = visitedLoaders.size,
            discoveredLoaders = discovered.take(MAX_DISCOVERED_ENTRIES),
        )
    }

    private fun classifyLoader(loaderName: String): LSPosedClassLoaderKind {
        if (containsFrameworkToken(loaderName)) {
            return LSPosedClassLoaderKind.INJECTED_FRAMEWORK
        }
        val lowered = loaderName.lowercase()
        return when {
            lowered.contains("bootclassloader") -> LSPosedClassLoaderKind.BOOT_OR_SYSTEM
            lowered.contains("inmemorydexclassloader") ||
                lowered.contains("delegatelastclassloader") ||
                lowered.contains("dexclassloader") -> LSPosedClassLoaderKind.IN_MEMORY_OR_CUSTOM
            else -> LSPosedClassLoaderKind.APP_OR_CONTEXT
        }
    }

    private companion object {
        private const val MAX_CHAIN_DEPTH = 10
        private const val DEEP_CHAIN_THRESHOLD = 5
        private const val MAX_DISCOVERED_ENTRIES = 24
    }
}
