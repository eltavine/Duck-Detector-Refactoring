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

package com.eltavine.duckdetector.features.lsposed.data.repository

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStartupIo
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoCounters
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoPair
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StartupIoEvidenceTest {
    private fun pair(delta: Long) = StartupIoPair(StartupIoCounters(51, 22 + delta), StartupIoCounters(38, 22))
    private fun compare(a: Long, b: Long) = LSPosedStartupIo(listOf(pair(a), pair(b)))

    @Test fun `only a repeated bounded gap raises one review signal`() {
        val match = compare(11, 18)
        val signal = requireNotNull(match.signal())
        assertEquals(LSPosedSignalSeverity.WARNING, signal.severity)
        val report = LSPosedReport.loading().copy(stage = LSPosedStage.READY, startupIo = match, signals = listOf(signal))
        assertEquals(0, report.dangerSignalCount)
        assertEquals(1, report.warningSignalCount)
        assertEquals(LSPosedMethodOutcome.WARNING, match.method().outcome)
        assertTrue(match.method().detail.contains("syscr  51"))
        assertTrue(match.method().detail.contains("syscw  33"))
        assertEquals(StartupIoState.NO_MATCH, compare(2, 8).state)
        assertNull(compare(5, 6).signal())
    }

    @Test fun `timeouts partial data noise and unsupported hosts never match`() {
        val partial = LSPosedStartupIo(listOf(pair(14)))
        for (observation in listOf(partial, partial.copy(error = "EACCES"), compare(9, 10), compare(5, 14),
            compare(-1, 14), compare(11, 19), compare(14, 14).copy(error = "timeout"))) {
            assertNull(observation.signal())
            assertTrue(observation.coverageLimited)
            assertEquals(LSPosedMethodOutcome.SUPPORT, observation.method().outcome)
        }
        assertEquals(StartupIoState.UNSUPPORTED, compare(14, 14).copy(supported = false).state)
    }
}
