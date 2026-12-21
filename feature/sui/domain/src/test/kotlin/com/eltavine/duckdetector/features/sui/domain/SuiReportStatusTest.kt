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

package com.eltavine.duckdetector.features.sui.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import org.junit.Assert.assertEquals
import org.junit.Test

class SuiReportStatusTest {

    @Test
    fun `loading and failed scans are informational`() {
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), SuiReport.loading().toDetectorStatus())
        assertEquals(DetectorStatus.info(InfoKind.ERROR), SuiReport.failed("failure").toDetectorStatus())
    }

    @Test
    fun `a scan that could not probe is not clean`() {
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), ready(probed = false).toDetectorStatus())
    }

    @Test
    fun `a probed scan without signals is clean`() {
        assertEquals(DetectorStatus.allClear(), ready(probed = true).toDetectorStatus())
    }

    @Test
    fun `an observed endpoint is a danger`() {
        val report = ready(probed = true, signals = listOf(SuiSignal(label = "label", detail = "detail")))

        assertEquals(DetectorStatus.danger(), report.toDetectorStatus())
    }

    @Test
    fun `unavailable probe is not clean even with other completed probes`() {
        val report = ready(true, listOf(
            SuiSignal("direct", "blocked", SuiSignalState.UNAVAILABLE),
            SuiSignal("mount", "none", SuiSignalState.NOT_OBSERVED),
        ))
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), report.toDetectorStatus())
    }

    @Test
    fun `artifact is a warning rather than an active endpoint`() {
        val report = ready(true, listOf(SuiSignal("file", "present", SuiSignalState.ARTIFACT)))
        assertEquals(DetectorStatus.warning(), report.toDetectorStatus())
    }

    @Test
    fun `timing anomaly remains danger even without a direct Binder`() {
        val report = ready(true, listOf(
            SuiSignal("direct", "no Binder", SuiSignalState.NOT_OBSERVED),
            SuiSignal("timing", "ratio > 1.7", SuiSignalState.TIMING_ANOMALY),
        ))
        assertEquals(DetectorStatus.danger(), report.toDetectorStatus())
    }

    @Test fun `diagnostic failure does not affect completed coverage`() {
        val diagnostic = SuiSignal("paired timing", "timeout", SuiSignalState.DIAGNOSTIC_UNAVAILABLE)
        val negative = SuiSignal("direct", "no Binder", SuiSignalState.NOT_OBSERVED)
        assertEquals(DetectorStatus.allClear(), ready(true, listOf(negative, diagnostic)).toDetectorStatus())
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), ready(false, listOf(diagnostic)).toDetectorStatus())
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT),
            ready(true, listOf(negative.copy(state = SuiSignalState.UNAVAILABLE), diagnostic)).toDetectorStatus())
    }

    @Test fun `experimental timing does not contribute to the verdict`() {
        val experiment = SuiSignal("experimental", "recorded detail", SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY)

        assertEquals(DetectorStatus.allClear(), ready(true, listOf(experiment)).toDetectorStatus())
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), ready(false, listOf(experiment)).toDetectorStatus())
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), ready(true, listOf(
            experiment, SuiSignal("coverage", "unavailable", SuiSignalState.UNAVAILABLE),
        )).toDetectorStatus())
        assertEquals(DetectorStatus.warning(), ready(true, listOf(
            experiment, SuiSignal("artifact", "observed", SuiSignalState.ARTIFACT),
        )).toDetectorStatus())
        assertEquals(DetectorStatus.danger(), ready(true, listOf(
            experiment, SuiSignal("timing", "anomaly", SuiSignalState.TIMING_ANOMALY),
        )).toDetectorStatus())
    }

    private fun ready(probed: Boolean, signals: List<SuiSignal> = emptyList()) =
        SuiReport(stage = SuiStage.READY, signals = signals, probed = probed)
}
