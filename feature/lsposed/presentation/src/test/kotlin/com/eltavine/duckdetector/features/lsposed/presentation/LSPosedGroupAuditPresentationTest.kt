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

package com.eltavine.duckdetector.features.lsposed.presentation

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedGroupAuditPresentationTest {
    private val report = LSPosedReport.loading().copy(
        stage = LSPosedStage.READY,
        packageVisibility = LSPosedPackageVisibility.FULL,
        signals = listOf(LSPosedSignal(
            id = "zygote_isolated_readproc_missing", probe = LSPosedProbe.ZYGOTE_PERMISSION,
            label = "Isolated readproc", value = "GID 3009 missing", group = LSPosedSignalGroup.RUNTIME,
            severity = LSPosedSignalSeverity.WARNING, detail = "The isolated helper has no readproc group",
        )),
        methods = listOf(LSPosedMethodResult(
            method = LSPosedMethod.ZYGOTE_PERMISSIONS, summary = "Isolated readproc missing",
            outcome = LSPosedMethodOutcome.WARNING, detail = "App permission GIDs match; isolated readproc is missing",
        )),
    )

    @Test fun `readproc warning uses the existing method and remains yellow in export`() {
        for (available in listOf(true, false)) {
            val model = LSPosedCardModelMapper().map(report.copy(zygotePermissionAvailable = available))
            assertEquals(DetectionSeverity.WARNING, model.status.severity)
            assertEquals("Zygote permissions need review", model.verdict)
            assertEquals(listOf("Zygote permissions"), model.methodRows.map { it.label })
            assertEquals(DetectionSeverity.WARNING, model.methodRows.single().status.severity)
            assertTrue(model.runtimeRows.any { it.label == "Isolated readproc" && it.status.severity == DetectionSeverity.WARNING })
            assertEquals(DetectionSeverity.WARNING, model.toDetectorReport().severity)
        }
    }

    @Test fun `a host permission mismatch still takes priority over a group warning`() {
        val danger = report.signals.single().copy(id = "zygote_gid_internet", severity = LSPosedSignalSeverity.DANGER)
        val model = LSPosedCardModelMapper().map(report.copy(signals = report.signals + danger))
        assertEquals(DetectionSeverity.DANGER, model.status.severity)
        assertEquals(DetectionSeverity.DANGER, model.toDetectorReport().severity)
    }
}
