// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.features.dangerousapps.domain.*
import org.junit.Assert.*
import org.junit.Test

class OplusDebugPackagePresentationTest {
    private val mapper = DangerousAppsCardModelMapper()
    private val target = DangerousAppsCatalog.targetByPackage.getValue("bin.mt.plus.canary")
    private val base = DangerousAppsReport.loading(listOf(target)).copy(
        stage = DangerousAppsStage.READY,
        packageVisibility = DangerousPackageVisibility.FULL,
        packageManagerVisibleCount = 200,
        packageChangeHistory = PackageChangeHistory(PackageChangeHistoryState.AVAILABLE),
        thanoxIpc = ThanoxIpcReport(ThanoxIpcState.NOT_OBSERVED),
    )
    private val record = OplusDebugPackages(
        state = OplusSettingState.AVAILABLE,
        scope = OplusQueryScope.FULL,
        comparedCount = 2,
    )

    @Test fun monitoredNameIsAWarningOutsideInstalledAndHmaTotals() {
        val report = base.copy(
            packageVisibility = DangerousPackageVisibility.RESTRICTED,
            oplusDebugPackages = record.copy(
                matchedPackages = listOf(target.packageName), scope = OplusQueryScope.DECLARED,
            ),
        )
        val model = mapper.map(report)
        assertEquals(DetectorStatus.warning(), model.status)
        assertEquals(OPLUS_MATCH, model.verdict)
        assertEquals(0, report.detectedCount)
        assertEquals(0, report.hiddenCount)
        assertTrue(model.packageItems.isEmpty())
        assertNull(model.hmaAlert)
        assertNull(model.packageSectionSeverity)
        val exported = model.toDetectorReport().blocks
        val rows = exported.filterIsInstance<ReportBlock.Rows>().single { it.title == "Detection methods" }.rows
        assertTrue(rows.single { it.label.contains("Settings.Secure") }.detail.orEmpty().contains(target.packageName))
        assertTrue(rows.single { it.label.startsWith("debug_package") }.detail.orEmpty().contains("<queries>"))
        assertFalse(exported.any { it.title == "Detected Packages" || it.title.startsWith("HMA Alert") })
    }

    @Test fun missingUnmonitoredNameYieldsAnAggregateWarningWithoutIdentification() {
        val model = mapper.map(base.copy(oplusDebugPackages = record.copy(missingCount = 1)))
        assertEquals(DetectorStatus.warning(), model.status)
        assertEquals(OPLUS_MISMATCH, model.verdict)
        assertTrue(model.summary.contains("profile boundaries"))
        assertNull(model.hmaAlert)
        val row = model.methodRows.single { it.label.startsWith("debug_package") }
        assertEquals(DetectorStatus.warning(), row.status)
        assertTrue(row.detail.orEmpty().contains("getInstalledPackages + getPackageInfo"))
        assertTrue(row.detail.orEmpty().contains("unresolved=1"))
        assertFalse(row.detail.orEmpty().contains(target.packageName))
    }

    @Test fun unavailableOrAmbiguousEvidenceCannotClearAnApplicableScan() {
        val cases = listOf(
            OplusSettingState.EMPTY, OplusSettingState.INVALID, OplusSettingState.TOO_LARGE,
            OplusSettingState.UNAVAILABLE, OplusSettingState.PERMISSION_DENIED,
        ).map { OplusDebugPackages(it) } + listOf(
            record.copy(missingCount = 1, limits = setOf(OplusComparisonLimit.PROFILE_AMBIGUOUS)),
            record.copy(limits = setOf(OplusComparisonLimit.QUERY_FAILED)),
        )
        for (incomplete in cases) {
            val model = mapper.map(base.copy(oplusDebugPackages = incomplete))
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), model.status)
            assertEquals(OPLUS_INCOMPLETE, model.verdict)
            assertNull(model.hmaAlert)
        }
    }

    @Test fun unstableSettingsDoNotExportApparentComparisonResults() {
        val result = OplusDebugPackages(
            OplusSettingState.UNSTABLE, limits = setOf(OplusComparisonLimit.SETTING_CHANGED),
        )
        val model = mapper.map(base.copy(oplusDebugPackages = result))
        val rows = model.toDetectorReport().blocks.filterIsInstance<ReportBlock.Rows>()
            .single { it.title == "Detection methods" }.rows
        val observation = rows.single { it.label.contains("debug_package") }
        assertEquals("Inconclusive", observation.value)
        assertEquals("SETTING_CHANGED", observation.detail)
        assertEquals(OPLUS_INCOMPLETE, model.verdict)
    }

    @Test fun ordinarySideloadAndInapplicableDevicePreserveTheBaseline() {
        for (result in listOf(record, OplusDebugPackages(OplusSettingState.UNSUPPORTED))) {
            val model = mapper.map(base.copy(oplusDebugPackages = result))
            assertEquals(DetectorStatus.allClear(), model.status)
            assertEquals("No known risky packages", model.verdict)
        }
    }

    @Test fun directEvidenceRemainsStrongerThanSettings() {
        val finding = DangerousAppFinding(target, listOf(DangerousDetectionMethod(DangerousDetectionMethodKind.FUSE_STAT)))
        val model = mapper.map(base.copy(
            findings = listOf(finding), hiddenFromPackageManager = listOf(finding),
            oplusDebugPackages = record.copy(matchedPackages = listOf(target.packageName), missingCount = 1),
        ))
        assertEquals(DetectorStatus.danger(), model.status)
        assertEquals("HMA-style concealment detected", model.verdict)
        assertEquals(listOf("FUSE stat"), model.hmaAlert?.hiddenPackages?.single()?.methods)
    }
}
