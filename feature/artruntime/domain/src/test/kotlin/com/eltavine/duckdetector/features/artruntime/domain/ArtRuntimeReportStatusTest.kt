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

package com.eltavine.duckdetector.features.artruntime.domain

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import org.junit.Assert.assertEquals
import org.junit.Test

class ArtRuntimeReportStatusTest {

    @Test
    fun `failed reports preserve technical errors and default unclassified diagnostics to raw messages`() {
        val raw = ArtRuntimeReport.failed("vendor probe error: errno=13")
        assertEquals(ArtRuntimeStage.FAILED, raw.stage)
        assertEquals(ArtRuntimeFailureKind.MESSAGE, raw.failureKind)
        assertEquals("vendor probe error: errno=13", raw.errorMessage)
        assertEquals(false, raw.probed)

        val probe = ArtRuntimeReport.failed(
            "IllegalStateException: boom",
            ArtRuntimeFailureKind.PROBE_FAILED,
        )
        assertEquals(ArtRuntimeStage.FAILED, probe.stage)
        assertEquals(ArtRuntimeFailureKind.PROBE_FAILED, probe.failureKind)
        assertEquals("IllegalStateException: boom", probe.errorMessage)
        assertEquals(false, probe.probed)
    }

    @Test
    fun `unprobed or partial report stays informational`() {
        assertEquals(DetectionSeverity.INFO, ArtRuntimeReport.loading().toDetectorStatus().severity)
        val unprobed = ArtRuntimeReport(stage = ArtRuntimeStage.READY, probed = false)
        assertEquals(DetectionSeverity.INFO, unprobed.toDetectorStatus().severity)
    }

    @Test
    fun `clean fully probed report returns all clear and partial probes stay informational`() {
        val clean = ArtRuntimeReport(
            stage = ArtRuntimeStage.READY,
            probed = true,
            expectedMethodCount = 5,
            auditedMethodCount = 5,
            statusReadable = true,
            tracerPid = 0,
            taskListReadable = true,
            totalTaskCount = 8,
        )
        assertEquals(DetectionSeverity.ALL_CLEAR, clean.toDetectorStatus().severity)

        listOf(
            clean.copy(auditedMethodCount = 4, failedMethodCount = 1),
            clean.copy(tracerPid = -1),
            clean.copy(totalTaskCount = 0, unreadableTaskCount = 2),
            clean.copy(unreadableTaskCount = 1),
        ).forEach { partial ->
            assertEquals(DetectionSeverity.INFO, partial.toDetectorStatus().severity)
        }
    }

    @Test
    fun `danger and warning signals map to corresponding detector status`() {
        val warningReport = ArtRuntimeReport(
            stage = ArtRuntimeStage.READY,
            probed = true,
            auditedMethodCount = 5,
            statusReadable = true,
            tracerPid = 0,
            taskListReadable = true,
            totalTaskCount = 8,
            signals = listOf(
                ArtRuntimeSignal(
                    id = "jdwp_debuggable",
                    probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                    label = "JDWP debugger",
                    value = "Connected",
                    severity = ArtRuntimeSeverity.WARNING,
                    detail = "Debugger attached to debuggable build.",
                ),
            ),
        )
        assertEquals(DetectionSeverity.WARNING, warningReport.toDetectorStatus().severity)

        val dangerReport = warningReport.copy(
            signals = warningReport.signals + ArtRuntimeSignal(
                id = "native_flag_app_oncreate",
                probe = ArtRuntimeProbeKind.METHOD_MODIFIERS,
                label = "Application.onCreate",
                value = "Modifier.NATIVE",
                severity = ArtRuntimeSeverity.DANGER,
                detail = "Pure-Java framework method carries kAccNative.",
            ),
        )
        assertEquals(DetectionSeverity.DANGER, dangerReport.toDetectorStatus().severity)
    }
}
