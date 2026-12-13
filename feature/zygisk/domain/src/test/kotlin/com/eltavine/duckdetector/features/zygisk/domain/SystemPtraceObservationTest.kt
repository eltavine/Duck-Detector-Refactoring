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

package com.eltavine.duckdetector.features.zygisk.domain

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPtraceObservationTest {
    private fun sample(perThread: Long = 7, init: Long = 3, zygote: Long = 10) = SystemPtraceObservation(
        requested = true, api = 36, collected = true, zygotePid = 250,
        readproc = IsolatedReadprocState.PRESENT,
        calibrationConfirmed = true, calibrationThreads = 8, calibrationReads = 3 + perThread * 7,
        baseline = listOf(3, 3), tracedControl = listOf(5, 5),
        initReads = listOf(init, init), zygoteReads = listOf(zygote, zygote),
    )

    private fun report(observation: SystemPtraceObservation) = ZygiskReport.loading().copy(
        stage = ZygiskStage.READY, fdTrapAvailable = true, nativeAvailable = true,
        simdStack = ZygiskSimdStackObservation(ZygiskSimdStackState.COLLECTED, 1, 0),
        atexitTable = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED),
        pthreadKeyTable = ZygiskPthreadKeyObservation(state = ZygiskPthreadKeyState.COLLECTED),
        systemPtrace = observation,
    )

    @Test fun `requested incomplete coverage prevents an all clear`() {
        val samples = listOf(
            sample().copy(collected = false),
            sample().copy(readproc = IsolatedReadprocState.UNKNOWN),
            sample().copy(readproc = IsolatedReadprocState.MISSING),
            sample().copy(api = 28),
            sample().copy(tracedControl = listOf(3, 3)),
            sample().copy(calibrationConfirmed = false),
            sample().copy(initReads = listOf(3, 5)),
            sample(init = 59),
            sample().copy(zygoteReads = listOf(-1, -1)),
        )
        samples.forEach { observation ->
            val report = report(observation)
            assertEquals(DetectionSeverity.INFO, report.toDetectorStatus().severity)
            assertFalse(report.fullyClean)
            assertTrue(report.supportOnly)
        }
    }

    @Test fun `two clean target fits allow an all clear`() {
        val report = report(sample())
        assertTrue(report.fullyClean)
        assertFalse(report.supportOnly)
        assertEquals(DetectionSeverity.ALL_CLEAR, report.toDetectorStatus().severity)
    }

    @Test fun `system ptrace counts add to existing strong evidence`() {
        val report = report(sample(init = 5, zygote = 12)).copy(
            nativeStrongHitCount = 1, fdTrapDetected = true,
        )
        assertEquals(4, report.strongHitCount)
        assertEquals(DetectionSeverity.DANGER, report.toDetectorStatus().severity)
        assertFalse(report.fullyClean)
    }

    @Test fun `old and new thread costs are learned from calibration`() {
        for (cost in listOf(3L, 7L)) {
            val result = sample(cost, init = 5, zygote = 3 + cost + 2).analysis
            assertEquals(cost, result.perThread)
            assertEquals(listOf(1, 2), result.targets.map { it.threads })
            assertEquals(listOf(1, 1), result.targets.map { it.tracedThreads })
            assertEquals(2, result.detectedCount)
        }
    }

    @Test fun `a zero traced fit stays separate from unavailable`() {
        val result = sample().analysis
        assertEquals(listOf(SystemPtraceVerdict.UNTRACED, SystemPtraceVerdict.UNTRACED), result.targets.map { it.verdict })
        assertFalse(result.reducedCoverage)
        assertEquals(0, result.detectedCount)
    }

    @Test fun `one target hit remains red when the other has no samples`() {
        val observation = sample(init = 5).copy(zygoteReads = listOf(-1, -1), error = "exec failed")
        val report = report(observation)
        assertEquals(DetectionSeverity.DANGER, report.toDetectorStatus().severity)
        assertEquals(1, report.strongHitCount)
        assertEquals(1, report.dangerSignalCount)
        assertEquals(1, report.directSignalCount)
        assertTrue(report.systemPtrace.analysis.reducedCoverage)
        assertFalse(report.supportOnly)
        assertFalse(report.fullyClean)
        assertEquals(0, report.nativeStrongHitCount)
    }

    @Test fun `zygote alone can raise the report to red`() {
        val report = report(sample(zygote = 12))
        assertEquals(DetectionSeverity.DANGER, report.toDetectorStatus().severity)
        assertEquals(SystemPtraceVerdict.TRACED, report.systemPtrace.analysis.targets[1].verdict)
    }

    @Test fun `failed controls never turn target excess into a hit`() {
        val observation = sample(init = 5).copy(tracedControl = listOf(3, 3))
        assertEquals(0, observation.analysis.detectedCount)
        assertEquals(SystemPtraceVerdict.CONTROL_FAILED, observation.analysis.targets[0].verdict)
        assertEquals(SystemPtraceVerdict.CONTROL_FAILED, sample(init = 5).copy(baseline = listOf(3, 4)).analysis.targets[0].verdict)
    }

    @Test fun `changed calibration threads invalidate an otherwise integral cost`() {
        val observation = sample(init = 17).copy(calibrationReads = 45, calibrationConfirmed = false)
        assertEquals(SystemPtraceVerdict.CALIBRATION_FAILED, observation.analysis.targets[0].verdict)
        assertEquals(0, observation.analysis.detectedCount)
    }

    @Test fun `fractional calibration cost has no fallback`() {
        assertEquals(SystemPtraceVerdict.CALIBRATION_FAILED, sample().copy(calibrationReads = 51).analysis.targets[0].verdict)
    }

    @Test fun `changing target counts remain inconclusive`() {
        assertEquals(SystemPtraceVerdict.UNSTABLE, sample().copy(initReads = listOf(3, 5)).analysis.targets[0].verdict)
    }

    @Test fun `seven traced and nine untraced threads are ambiguous`() {
        assertEquals(SystemPtraceVerdict.AMBIGUOUS, sample(init = 59).analysis.targets[0].verdict)
    }

    @Test fun `counts below the baseline and above the search bound are unknown`() {
        assertEquals(SystemPtraceVerdict.AMBIGUOUS, sample(init = 1).analysis.targets[0].verdict)
        assertEquals(SystemPtraceVerdict.AMBIGUOUS, sample(init = 3L + 7 * 64).analysis.targets[0].verdict)
    }

    @Test fun `unsupported and missing collection do not look clean`() {
        assertEquals(SystemPtraceVerdict.UNSUPPORTED, sample().copy(api = 28).analysis.targets[0].verdict)
        assertEquals(SystemPtraceVerdict.UNAVAILABLE, sample().copy(collected = false).analysis.targets[0].verdict)
    }
}
