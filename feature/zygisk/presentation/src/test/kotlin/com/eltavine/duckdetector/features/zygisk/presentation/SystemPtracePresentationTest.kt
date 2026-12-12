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

package com.eltavine.duckdetector.features.zygisk.presentation

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.features.zygisk.domain.IsolatedReadprocState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceObservation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPtracePresentationTest {
    private fun report(init: Long = 5, zygote: Long = 10) = ZygiskReport.loading().copy(
        stage = ZygiskStage.READY, fdTrapAvailable = true, nativeAvailable = true,
        atexitTable = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED),
        pthreadKeyTable = com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyObservation(
            state = com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState.COLLECTED,
        ),
        systemPtrace = SystemPtraceObservation(
            requested = true, api = 36, collected = true, zygotePid = 250,
            readproc = IsolatedReadprocState.PRESENT,
            calibrationConfirmed = true, calibrationThreads = 8, calibrationReads = 52,
            baseline = listOf(3, 3), tracedControl = listOf(5, 5),
            initReads = listOf(init, init), zygoteReads = listOf(zygote, zygote),
        ),
    )

    @Test fun `existing card shows separate process rows and red headline`() {
        val model = ZygiskCardModelMapper().map(report())
        assertEquals("Zygisk", model.title)
        assertEquals(DetectionSeverity.DANGER, model.status.severity)
        assertEquals("System ptrace evidence detected", model.verdict)
        assertEquals(listOf("init ptrace (I/O)"), model.signalRows.map { it.label })
        assertEquals("1", model.stateRows.single { it.label == "Strong signals" }.value)
        assertEquals(DetectionSeverity.DANGER, model.methodRows.single { it.label == "init ptrace (I/O)" }.status.severity)
        assertEquals(DetectionSeverity.ALL_CLEAR, model.methodRows.single { it.label == "zygote ptrace (I/O)" }.status.severity)
        assertTrue(model.summary.contains("does not identify an injection or root framework"))
        val exported = model.toDetectorReport()
        assertEquals(DetectionSeverity.DANGER, exported.severity)
    }

    @Test fun `zygote hit is red even when init is unknown`() {
        val model = ZygiskCardModelMapper().map(report(init = -1, zygote = 12))
        assertEquals(DetectionSeverity.DANGER, model.status.severity)
        assertEquals(DetectionSeverity.INFO, model.methodRows.single { it.label == "init ptrace (I/O)" }.status.severity)
        assertEquals(DetectionSeverity.DANGER, model.methodRows.single { it.label == "zygote ptrace (I/O)" }.status.severity)
    }

    @Test fun `missing target coverage cannot show a green headline`() {
        val model = ZygiskCardModelMapper().map(report(init = -1))
        assertEquals(DetectionSeverity.INFO, model.status.severity)
        assertEquals("Support", model.stateRows.single { it.label == "State" }.value)
        assertEquals("Partial", model.stateRows.single { it.label == "Confidence" }.value)
        assertEquals(DetectionSeverity.INFO, model.toDetectorReport().severity)
    }

    @Test fun `ambiguous model produces neither red nor green`() {
        val rows = systemPtraceRows(report(init = 59, zygote = -1).systemPtrace)
        assertTrue(rows.all { it.status.severity == DetectionSeverity.INFO })
        assertFalse(rows.any { it.value == "No ptrace evidence" })
    }

    @Test fun `readproc failure only reduces IO coverage without another group warning`() {
        val original = report()
        for (state in listOf(IsolatedReadprocState.MISSING, IsolatedReadprocState.UNKNOWN)) {
            val report = original.copy(systemPtrace = original.systemPtrace.copy(readproc = state))
            val model = ZygiskCardModelMapper().map(report)
            assertEquals(DetectionSeverity.INFO, model.status.severity)
            assertEquals(0, report.warningSignalCount)
            assertFalse(model.methodRows.any { it.label == "Isolated readproc" })
            assertTrue(model.signalRows.all { it.status.severity == DetectionSeverity.INFO })
        }
    }
}
