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

import com.eltavine.duckdetector.testhelpers.clean.NeutralLoader
import com.eltavine.duckdetector.testhelpers.suspicious.LsposedRuntimeClassLoader
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedClassLoaderProbeTest {

    private val probe = LSPosedClassLoaderProbe()

    @Test
    fun `loader token reports danger`() {
        val loader = LsposedRuntimeClassLoader(parent = NeutralLoader(null))

        val result = probe.evaluate(startingLoaders = listOf(loader))

        assertEquals(1, result.hitCount)
        assertEquals(LSPosedSignalSeverity.DANGER, result.signals.single().severity)
        assertTrue(result.signals.single().detail.contains("LsposedRuntimeClassLoader"))
    }

    @Test
    fun `deep clean chain reports warning`() {
        val loader = NeutralLoader(
            parent = NeutralLoader(
                parent = NeutralLoader(
                    parent = NeutralLoader(
                        parent = NeutralLoader(
                            parent = NeutralLoader(null),
                        ),
                    ),
                ),
            ),
        )

        val result = probe.evaluate(startingLoaders = listOf(loader))

        assertEquals(1, result.hitCount)
        assertEquals(LSPosedSignalSeverity.WARNING, result.signals.single().severity)
        assertTrue(result.signals.single().detail.contains("6 levels"))
    }

    @Test
    fun `short clean chain stays clear`() {
        val loader = NeutralLoader(parent = NeutralLoader(parent = NeutralLoader(null)))

        val result = probe.evaluate(startingLoaders = listOf(loader))

        assertTrue(result.signals.isEmpty())
        assertEquals(0, result.hitCount)
        assertEquals(3, result.jvmReachableCount)
        assertEquals(3, result.discoveredLoaders.size)
    }

    @Test
    fun `correlator flags detached ART ClassLoaders when native count exceeds JVM reachable chain`() {
        val loader = NeutralLoader(parent = NeutralLoader(null))
        val probeResult = probe.evaluate(startingLoaders = listOf(loader))
        val snapshot = com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeSnapshot(
            available = true,
            artClassLoaderAvailable = true,
            artClassLoaderCount = 7,
            artClassLoaderHitCount = 0,
        )

        val correlation = LSPosedClassLoaderCensusCorrelator.correlate(probeResult, snapshot)

        assertEquals(2, correlation.census.jvmReachableCount)
        assertEquals(7, correlation.census.artRegisteredCount)
        assertEquals(5, correlation.census.detachedArtCount)
        assertEquals(1, correlation.extraSignals.size)
        assertEquals(LSPosedSignalSeverity.WARNING, correlation.extraSignals.single().severity)
    }

    @Test
    fun `correlator keeps large uncorroborated detached gap at warning and escalates only with suspicious loader`() {
        val cleanResult = probe.evaluate(startingLoaders = listOf(NeutralLoader(parent = NeutralLoader(null))))
        val snapshot = com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeSnapshot(
            available = true,
            artClassLoaderAvailable = true,
            artClassLoaderCount = 12,
            artClassLoaderHitCount = 1,
        )

        val uncorroborated = LSPosedClassLoaderCensusCorrelator.correlate(cleanResult, snapshot)
        assertEquals(10, uncorroborated.census.detachedArtCount)
        assertEquals(LSPosedSignalSeverity.WARNING, uncorroborated.extraSignals.single().severity)

        val suspiciousResult = probe.evaluate(
            startingLoaders = listOf(LsposedRuntimeClassLoader(parent = NeutralLoader(null))),
        )
        val corroborated = LSPosedClassLoaderCensusCorrelator.correlate(suspiciousResult, snapshot)
        assertEquals(10, corroborated.census.detachedArtCount)
        assertEquals(LSPosedSignalSeverity.DANGER, corroborated.extraSignals.single().severity)
    }
}
