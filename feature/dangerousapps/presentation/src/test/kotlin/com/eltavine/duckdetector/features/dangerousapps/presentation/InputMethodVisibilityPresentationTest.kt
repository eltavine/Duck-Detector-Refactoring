// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.presentation

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppFinding
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsCatalog
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsStage
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethod
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorCheck
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class InputMethodVisibilityPresentationTest {
    private fun report(state: HmaCheckState) = DangerousAppsReport(
        DangerousAppsStage.READY, DangerousPackageVisibility.FULL, 200, false, false,
        emptyList(), emptyList(), emptyList(), emptyList(),
        behaviorChecks = listOf(HmaBehaviorCheck(
            HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY, state,
            "System registration and package lookup were compared.", packages = listOf("example.keyboard"),
        )),
    )

    @Test fun `default input method mismatch warns and exports its package without a catalog finding`() {
        val result = report(HmaCheckState.INCONSISTENT)
        val model = DangerousAppsCardModelMapper().map(result)
        assertEquals(DetectionSeverity.WARNING, model.status.severity)
        assertEquals(0, result.hiddenCount)
        assertEquals(0, result.detectedCount)
        assertTrue(model.packageItems.isEmpty())
        assertNull(model.hmaAlert)
        assertEquals("Platform behavior mismatch observed", model.verdict)
        assertEquals(
            "The current default input method remains registered with the system, but PackageManager reports its package as missing.",
            model.summary,
        )
        val row = model.methodRows.single { it.label == HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY.label }
        assertEquals(DetectorStatus.warning(), row.status)
        assertTrue(row.detail.orEmpty().contains("example.keyboard"))
        assertEquals(DetectorStatus.warning(), model.headerFacts.single {
            it.fact == DangerousAppsHeaderFact.RUNTIME
        }.status)
        assertEquals(DetectorStatus.warning(), model.impactRows.single().status)
        val exported = model.toDetectorReport()
        assertEquals(DetectionSeverity.WARNING, exported.severity)
        val exportedRow = exported.blocks.filterIsInstance<ReportBlock.Rows>()
            .single { it.title == "Detection methods" }.rows.single { it.label == row.label }
        assertEquals(row.detail, exportedRow.detail)
    }

    @Test fun `input method source failure stays visible without a mismatch warning`() {
        val model = DangerousAppsCardModelMapper().map(report(HmaCheckState.UNAVAILABLE))
        assertEquals(DetectionSeverity.INFO, model.status.severity)
        val row = model.methodRows.single { it.label == HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY.label }
        assertEquals(DetectorStatus.info(InfoKind.ERROR), row.status)
        assertEquals("Behavior checks incomplete", model.verdict)
    }

    @Test fun `input method check preserves an existing hidden catalog danger`() {
        val target = DangerousAppsCatalog.targets.first()
        val finding = DangerousAppFinding(target, listOf(
            DangerousDetectionMethod(DangerousDetectionMethodKind.OPEN_APK_FD),
        ))
        val result = report(HmaCheckState.INCONSISTENT).copy(
            targets = listOf(target), findings = listOf(finding), hiddenFromPackageManager = listOf(finding),
        )
        val model = DangerousAppsCardModelMapper().map(result)
        assertEquals(DetectionSeverity.DANGER, model.status.severity)
        assertEquals(1, result.hiddenCount)
        assertTrue(model.hmaAlert != null)
        assertTrue(model.summary.contains("absent from PackageManager inventory"))
        assertEquals(DetectionSeverity.DANGER, model.toDetectorReport().severity)
    }
}
