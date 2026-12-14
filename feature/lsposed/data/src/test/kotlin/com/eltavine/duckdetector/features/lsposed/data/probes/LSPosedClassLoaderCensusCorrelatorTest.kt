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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedClassLoaderCensusCorrelatorTest {

    @Test
    fun normalLoaderGapIsDiagnosticOnly() {
        val census = LSPosedClassLoaderCensusCorrelator.correlate(
            probeResult = LSPosedClassLoaderProbeResult(
                signals = emptyList(),
                hitCount = 0,
                jvmReachableCount = 3,
            ),
            nativeSnapshot = LSPosedNativeSnapshot(
                available = true,
                artClassLoaderAvailable = true,
                artClassLoaderCount = 8,
            ),
        )

        assertTrue(census.artAvailable)
        assertEquals(8, census.artRegisteredCount)
        assertEquals(3, census.jvmReachableCount)
        assertEquals(5, census.censusGapCount)
    }

    @Test
    fun unavailableArtDoesNotInferGap() {
        val census = LSPosedClassLoaderCensusCorrelator.correlate(
            probeResult = LSPosedClassLoaderProbeResult(
                signals = emptyList(),
                hitCount = 0,
                jvmReachableCount = 3,
            ),
            nativeSnapshot = LSPosedNativeSnapshot(available = true),
        )

        assertFalse(census.artAvailable)
        assertEquals(0, census.censusGapCount)
    }
}
