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

import com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeSnapshot
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedClassLoaderCensus
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity

internal data class LSPosedClassLoaderCorrelation(
    val census: LSPosedClassLoaderCensus,
    val extraSignals: List<LSPosedSignal>,
)

/**
 * Correlates the JVM-reachable ClassLoader graph against ART's internal
 * `ClassLinker::class_loaders_` registry.
 *
 * Isolated Xposed/LSPosed module loaders and `LSPosedBridge` loaders are registered in ART's
 * `ClassLinker` without being attached to the target app's `PathClassLoader` or thread
 * `contextClassLoader` chains, creating a positive gap between ART-registered and JVM-reachable
 * loaders. These registries enumerate different sets, so a count gap does
 * not establish the number or identities of hidden ClassLoaders.
 */
internal object LSPosedClassLoaderCensusCorrelator {

    private const val GAP_REVIEW_THRESHOLD = 4

    fun correlate(
        probeResult: LSPosedClassLoaderProbeResult,
        nativeSnapshot: LSPosedNativeSnapshot,
    ): LSPosedClassLoaderCorrelation {
        val artAvailable = nativeSnapshot.available && nativeSnapshot.artClassLoaderAvailable
        val artCount = if (artAvailable) nativeSnapshot.artClassLoaderCount else 0
        val countGap = if (artAvailable && probeResult.jvmReachableCount > 0) {
            (artCount - probeResult.jvmReachableCount).coerceAtLeast(0)
        } else {
            0
        }

        val census = LSPosedClassLoaderCensus(
            jvmReachableCount = probeResult.jvmReachableCount,
            artRegisteredCount = artCount,
            censusGapCount = countGap,
            artAvailable = artAvailable,
            entries = probeResult.discoveredLoaders,
        )

        val extraSignals = if (artAvailable &&
            countGap >= GAP_REVIEW_THRESHOLD
        ) {
            val hasSuspiciousLoaderToken = probeResult.signals.any {
                it.severity == LSPosedSignalSeverity.DANGER
            }
            // Off-chain plugin DEX caches can legitimately retain registered ClassLoaders on clean
            // hosts; escalate to DANGER only when corroborated by a suspicious loader token.
            val severity = if (hasSuspiciousLoaderToken) {
                LSPosedSignalSeverity.DANGER
            } else {
                LSPosedSignalSeverity.WARNING
            }
            listOf(
                LSPosedSignal(
                    id = "art_classloader_count_gap",
                    probe = LSPosedProbe.ART_CLASSLOADER,
                    label = "ART/JVM ClassLoader count gap",
                    value = "$countGap difference",
                    group = LSPosedSignalGroup.NATIVE,
                    severity = severity,
                    detail = "ART ClassLinker registered $artCount ClassLoaders, while JVM thread/app chains reached ${probeResult.jvmReachableCount} ($countGap count difference; no loader identities inferred).",
                    detailMonospace = true,
                ),
            )
        } else {
            emptyList()
        }

        return LSPosedClassLoaderCorrelation(
            census = census,
            extraSignals = extraSignals,
        )
    }
}
