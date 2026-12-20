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
import com.eltavine.duckdetector.features.lsposed.data.startup.startupIoReference
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoCounters
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoPair
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StartupIoEvidenceTest {
    private val fingerprint = "google/sdk_gphone64_arm64/emu64a:15/AE3A.240806.043/12960925:userdebug/dev-keys"
    private val kernel = "6.6.30-android15-8-gdd9c02ccfe27-ab11987101-4k"
    private val reference = requireNotNull(startupIoReference(fingerprint, kernel, false))

    private fun compare(vararg deltas: Long) = LSPosedStartupIo(
        pairs = deltas.map { StartupIoPair(StartupIoCounters(51, 22 + it), StartupIoCounters(38, 22)) },
        reference = reference,
    )

    @Test fun `the matched reference supplies one indirect warning with auditable ranks`() {
        val match = compare(13, 14, 16)
        val signal = requireNotNull(match.signal())
        assertEquals(LSPosedSignalSeverity.WARNING, signal.severity)
        val report = LSPosedReport.loading().copy(stage = LSPosedStage.READY, startupIo = match, signals = listOf(signal))
        assertEquals(0, report.dangerSignalCount)
        assertEquals(1, report.warningSignalCount)
        assertEquals(LSPosedMethodOutcome.WARNING, match.method().outcome)
        assertTrue(match.method().detail.contains("syscr  51"))
        assertTrue(match.method().detail.contains("syscw  35"))
        assertTrue(match.method().detail.contains("540/540"))
        assertEquals(StartupIoState.NO_MATCH, compare(5, 6, 7).state)
        assertNull(compare(5, 6, 7).signal())
        assertEquals(StartupIoState.REVIEW, compare(20, 21, 22).state)
    }

    @Test fun `isolated variation changes the live boundary for the same three deltas`() {
        fun scan(vararg isolated: Long) = LSPosedStartupIo(
            pairs = isolated.map { StartupIoPair(StartupIoCounters(60, it + 14), StartupIoCounters(40, it)) },
            reference = reference,
        )
        val calm = scan(20, 20, 20)
        val noisy = scan(20, 24, 28)
        assertEquals(29.0, requireNotNull(calm.comparison).reviewBoundary, 0.0)
        assertEquals(44.5, requireNotNull(noisy.comparison).reviewBoundary, 0.0)
        assertEquals(StartupIoState.REVIEW, calm.state)
        assertEquals(StartupIoState.INCONCLUSIVE, noisy.state)
        assertNull(noisy.signal())
        assertTrue(noisy.method().detail.contains("44.5"))
    }

    @Test fun `another build kernel or debug flag cannot silently borrow AVD controls`() {
        assertNull(startupIoReference("other", kernel, false))
        assertNull(startupIoReference(fingerprint, "6.6.30-other", false))
        assertNull(startupIoReference(fingerprint, kernel, true))
        assertEquals(60, reference.size)
    }

    @Test fun `timeouts partial data noise and unsupported hosts never warn`() {
        val full = compare(14, 14, 14)
        for (observation in listOf(
            compare(14, 14), full.copy(error = "EACCES"), full.copy(error = "timeout"),
            compare(6, 7, 14), full.copy(reference = null),
        )) {
            assertNull(observation.signal())
            assertTrue(observation.coverageLimited)
            assertEquals(LSPosedMethodOutcome.SUPPORT, observation.method().outcome)
        }
        val unmatched = compare(14, 12, 99).copy(reference = null)
        assertEquals(14L, unmatched.medianWriteDelta)
        assertTrue(unmatched.method().detail.contains("Median paired Δsyscw 14"))
        assertNull(unmatched.comparison)
        assertNull(full.copy(error = "timeout").medianWriteDelta)
        val unsupported = full.copy(supported = false)
        assertEquals(StartupIoState.UNSUPPORTED, unsupported.state)
        assertEquals(LSPosedMethodOutcome.SUPPORT, unsupported.method().outcome)
        assertNull(unsupported.signal())
    }
}
