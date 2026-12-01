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

package com.eltavine.duckdetector.features.nativeroot.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KernelSuSyscallTimingAggregationTest {
    @Test fun independentSignalRaisesNativeRootToDanger() {
        val baseline = NativeRootReport.loading().copy(
            stage = NativeRootStage.READY, nativeAvailable = true)
        val positive = KernelSuSyscallTimingObservation(
            state = KernelSuSyscallTimingState.MEASURED, anomalies = 7001)
        val report = baseline.copy(kernelSuSyscallTiming = positive)
        assertTrue(report.hasDangerFindings)
        assertEquals(DetectorStatus.danger(), report.toDetectorStatus())
        assertEquals(1, report.dangerFindingCount)
        assertFalse(report.kernelSuDetected)
        assertTrue(report.detectedFamilies.isEmpty())
    }

    @Test fun thresholdEqualToSevenThousandIsNotPositive() {
        val baseline = NativeRootReport.loading().copy(stage = NativeRootStage.READY, nativeAvailable = true)
        val below = baseline.copy(kernelSuSyscallTiming = KernelSuSyscallTimingObservation(
            state = KernelSuSyscallTimingState.MEASURED, anomalies = 7000))
        assertFalse(below.hasDangerFindings)
        assertEquals(0, below.dangerFindingCount)
    }
    @Test fun `inconclusive applicable timing prevents all clear`() {
        val completeCore = NativeRootReport.loading().copy(
            stage = NativeRootStage.READY, nativeAvailable = true,
            cgroupAvailable = true, ksuSupercallAttempted = true,
            isolatedMountProbeAvailable = true,
        )
        val optional = completeCore.copy(
            kernelSuTiming = KernelSuTimingObservation(
                collection = KernelSuTimingCollection.PARTIAL,
            ),
            kernelSuSyscallTiming = KernelSuSyscallTimingObservation(
                state = KernelSuSyscallTimingState.UNAVAILABLE,
            ),
        )
        assertTrue(optional.hasReducedCoverage())
        assertFalse(optional.hasCoreReducedCoverage())
        assertEquals(DetectorStatus.info(com.eltavine.duckdetector.core.evidence.InfoKind.SUPPORT), optional.toDetectorStatus())
        assertEquals(DetectorStatus.info(com.eltavine.duckdetector.core.evidence.InfoKind.SUPPORT),
            optional.copy(ksuSupercallAttempted = false).toDetectorStatus())
    }

}
