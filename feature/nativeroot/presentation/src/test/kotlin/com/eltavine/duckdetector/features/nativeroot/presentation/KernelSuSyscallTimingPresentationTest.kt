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

package com.eltavine.duckdetector.features.nativeroot.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuSyscallTimingObservation
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuSyscallTimingState
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootReport
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootStage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class KernelSuSyscallTimingPresentationTest {
    @Test fun independentComparatorRaisesCardToDangerAndPreservesPrctl() {
        val report = NativeRootReport.loading().copy(
            stage = NativeRootStage.READY, nativeAvailable = true,
            kernelSuSyscallTiming = KernelSuSyscallTimingObservation(
                state = KernelSuSyscallTimingState.MEASURED,
                anomalies = 7001, cpu = 7, frequencyHz = 19200000u,
                faccessatFailures = 10000, fchownatFailures = 10000,
            )
        )
        val model = NativeRootCardModelMapper().map(report)
        assertEquals(DetectorStatus.danger(), model.status)
        assertTrue(model.verdict.contains("timing anomaly", ignoreCase = true))
        val row = model.methodRows.single { it.label == "kernelSuSyscallTiming" }
        assertEquals(DetectorStatus.danger(), row.status)
        assertTrue(row.detail.orEmpty().contains("7001/10000"))
        assertTrue(model.methodRows.any { it.label == "kernelSuPrctlTiming" })
        assertTrue(report.detectedFamilies.isEmpty())
    }

    @Test fun unstableFrequencyStepStaysInconclusiveInfoNotDanger() {
        val report = NativeRootReport.loading().copy(
            stage = NativeRootStage.READY, nativeAvailable = true,
            kernelSuSyscallTiming = KernelSuSyscallTimingObservation(
                state = KernelSuSyscallTimingState.INCONCLUSIVE,
                anomalies = 8114, cpu = 6, frequencyHz = 19200000u,
                faccessatFailures = 10000, fchownatFailures = 10000,
                controlAnomalies = 7067, attempts = 3, frequencyStepped = true,
                detail = "Inconclusive after 3 attempt(s): CPU scaling_cur_freq changed during sampling",
            )
        )
        val model = NativeRootCardModelMapper().map(report)
        val row = model.methodRows.single { it.label == "kernelSuSyscallTiming" }
        assertTrue(row.value.contains("Inconclusive"))
        assertEquals(DetectorStatus.info(com.eltavine.duckdetector.core.evidence.InfoKind.SUPPORT), row.status)
        assertTrue(row.detail.orEmpty().contains("freqStepped=true"))
    }
}
