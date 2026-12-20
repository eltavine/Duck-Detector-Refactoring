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

package com.eltavine.duckdetector.features.lsposed.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StartupIoComparisonTest {
    private val reference = StartupIoReference("fixture", (3L..9L).toList())

    private fun sample(
        isolated: List<Long>,
        gaps: List<Long>,
        control: StartupIoReference? = reference,
    ) = LSPosedStartupIo(
        pairs = isolated.zip(gaps) { writes, gap ->
            StartupIoPair(StartupIoCounters(50, writes + gap), StartupIoCounters(30, writes))
        },
        reference = control,
    )

    @Test fun `identical gaps follow the concurrent control spread`() {
        val steady = sample(listOf(20, 20, 20), listOf(15, 15, 15))
        val noisy = sample(listOf(20, 24, 28), listOf(15, 15, 15))
        assertEquals(StartupIoState.REVIEW, steady.state)
        assertEquals(StartupIoState.INCONCLUSIVE, noisy.state)
        assertTrue(requireNotNull(noisy.comparison).upperFence > requireNotNull(steady.comparison).upperFence)
    }

    @Test fun `translation shifts the normal range without changing evidence`() {
        val original = sample(listOf(20, 21, 20), listOf(18, 18, 19))
        val shifted = sample(listOf(120, 121, 120), listOf(18, 18, 19))
        val first = requireNotNull(original.comparison)
        val second = requireNotNull(shifted.comparison)
        assertEquals(StartupIoState.REVIEW, original.state)
        assertEquals(original.state, shifted.state)
        assertEquals(first.upperFence + 100, second.upperFence, 0.0)
        assertEquals(1.0, second.superiority, 0.0)
        assertEquals(63, second.wins)
    }

    @Test fun `ranks count ties at half weight and use inclusive quartiles`() {
        val result = requireNotNull(sample(listOf(20, 20, 20), listOf(6, 6, 6)).comparison)
        assertEquals(27, result.wins)
        assertEquals(9, result.ties)
        assertEquals(63, result.comparisons)
        assertEquals(0.5, result.superiority, 0.0)
        assertEquals(24.0, result.firstQuartile, 0.0)
        assertEquals(26.0, result.median, 0.0)
        assertEquals(28.0, result.thirdQuartile, 0.0)
        assertEquals(34.0, result.upperFence, 0.0)
        assertEquals(StartupIoState.NO_MATCH, result.state)
    }

    @Test fun `touching the fence or one unusual ordinary start is inconclusive`() {
        val baseline = listOf(20L, 20L, 20L)
        for (gaps in listOf(listOf(14L, 15L, 16L), listOf(5L, 5L, 100L), listOf(-2L, 5L, 5L))) {
            assertEquals(StartupIoState.INCONCLUSIVE, sample(baseline, gaps).state)
        }
        val flat = StartupIoReference("constant", listOf(5, 5, 5))
        assertEquals(StartupIoState.INCONCLUSIVE, sample(baseline, listOf(15, 15, 15), flat).state)
    }

    @Test fun `partial pairs missing calibration and invalid counters never expose a score`() {
        val normal = sample(listOf(20, 20, 20), listOf(6, 6, 6))
        val invalid = normal.pairs.first().copy(ordinary = StartupIoCounters(0, 22))
        for (scan in listOf(
            normal.copy(pairs = normal.pairs.take(2)),
            normal.copy(pairs = List(3) { invalid }),
            normal.copy(error = "timeout"),
            normal.copy(reference = StartupIoReference("overflow", List(3) { Long.MAX_VALUE })),
            normal.copy(reference = StartupIoReference("missing", emptyList())),
        )) {
            assertNull(scan.comparison)
            assertEquals(StartupIoState.UNAVAILABLE, scan.state)
        }
        assertEquals(StartupIoState.UNSUPPORTED, normal.copy(supported = false).state)
        assertNull(normal.copy(supported = false).comparison)
        assertEquals(StartupIoState.INCONCLUSIVE, normal.copy(reference = null).state)
        assertNull(normal.copy(reference = null).comparison)
    }
}
