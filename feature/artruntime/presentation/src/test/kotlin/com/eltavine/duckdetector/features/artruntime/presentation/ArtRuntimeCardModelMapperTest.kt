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

package com.eltavine.duckdetector.features.artruntime.presentation

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignal
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ArtRuntimeCardModelMapperTest {

    private val mapper = ArtRuntimeCardModelMapper()

    @Test
    fun `unprobed ready report stays not evaluated`() {
        val model = mapper.map(ArtRuntimeReport(stage = ArtRuntimeStage.READY, probed = false))
        assertEquals("Not evaluated", model.verdict)
        assertEquals(DetectionSeverity.INFO, model.status.severity)
    }

    @Test
    fun `clean probed report maps header facts, metrics, and inspector state`() {
        val model = mapper.map(
            ArtRuntimeReport(
                stage = ArtRuntimeStage.READY,
                probed = true,
                auditedMethodCount = 5,
                statusReadable = true,
                seccompMode = 2,
                taskListReadable = true,
                totalTaskCount = 18,
                artDaemonThreadCount = 6,
            ),
        )

        assertEquals(DetectionSeverity.ALL_CLEAR, model.status.severity)
        assertTrue(model.inspectorVisible)
        assertEquals(4, model.headerFacts.size)
        assertEquals(3, model.metrics.size)
        assertEquals("No ART method-flag or debugger signals", model.verdict)
    }

    @Test
    fun `danger signal surfaces high-risk ART runtime verdict`() {
        val model = mapper.map(
            ArtRuntimeReport(
                stage = ArtRuntimeStage.READY,
                probed = true,
                auditedMethodCount = 5,
                nativeFlaggedMethodCount = 1,
                statusReadable = true,
                taskListReadable = true,
                signals = listOf(
                    ArtRuntimeSignal(
                        id = "method_native_application_oncreate",
                        probe = ArtRuntimeProbeKind.METHOD_MODIFIERS,
                        label = "Application.onCreate",
                        value = "Modifier.NATIVE",
                        severity = ArtRuntimeSeverity.DANGER,
                        detail = "Flagged native.",
                    ),
                ),
            ),
        )

        assertEquals(DetectionSeverity.DANGER, model.status.severity)
        assertEquals("1 high-risk ART runtime signal(s)", model.verdict)
    }
}
