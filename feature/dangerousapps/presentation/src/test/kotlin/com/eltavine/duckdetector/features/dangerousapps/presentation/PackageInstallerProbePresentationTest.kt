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

package com.eltavine.duckdetector.features.dangerousapps.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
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
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistory
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeReport
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeState
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey as Key

class PackageInstallerProbePresentationTest {
    private val mapper = DangerousAppsCardModelMapper()
    private val label = DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION.label
    private val typedLabel = UiText.Message(Key.METHOD_KIND_PACKAGE_INSTALLER_SESSION)

    @Test fun `available probe with a hidden target is danger and exports its method row`() {
        val target = DangerousAppsCatalog.targets.first()
        val finding = DangerousAppFinding(
            target,
            listOf(DangerousDetectionMethod(DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION)),
        )
        val model = mapper.map(
            report(
                probe = PackageInstallerProbeReport(PackageInstallerProbeState.AVAILABLE, 5, 5),
                findings = listOf(finding),
                hidden = listOf(finding),
            ),
        )
        assertEquals(DetectionSeverity.DANGER, model.status.severity)
        assertEquals(DetectionSeverity.DANGER, model.packageSectionSeverity)
        assertNotNull(model.hmaAlert)
        val row = model.methodRows.single { it.label == label }
        assertEquals(DetectorStatus.danger(), row.status)
        assertTrue(row.value.contains("5/5"))
        val typedRow = model.cardCopy.methodRows.single { it.label == typedLabel }
        assertEquals(row.status, typedRow.status)
        assertEquals(UiText.Message(Key.INSTALLER_AVAILABLE, listOf(TextArg.Count(5), TextArg.Count(5))), typedRow.value)
        assertEquals(UiText.Message(Key.VERDICT_CONCEALMENT), model.typedCopy.verdict)
        assertEquals(listOf(typedLabel), model.cardCopy.packageItems.single().methods)
        assertTrue(row.detail.orEmpty().contains("Two random absent controls agreed"))
        val exported = model.toDetectorReport()
        val methods = exported.blocks.filterIsInstance<ReportBlock.Rows>()
            .single { it.title == "Detection methods" }.rows
        assertEquals(row.detail, methods.single { it.label == label }.detail)
        assertTrue(exported.blocks.filterIsInstance<ReportBlock.Verbatim>()
            .any { it.title.startsWith("HMA Alert") })
    }

    @Test fun `available probe finding without concealment stays warning`() {
        val target = DangerousAppsCatalog.targets.first()
        val finding = DangerousAppFinding(
            target,
            listOf(DangerousDetectionMethod(DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION)),
        )
        val model = mapper.map(
            report(
                probe = PackageInstallerProbeReport(PackageInstallerProbeState.AVAILABLE, 4, 4),
                findings = listOf(finding),
            ),
        )
        assertEquals(DetectionSeverity.WARNING, model.status.severity)
        assertEquals("1 risky package(s) surfaced", model.verdict)
        assertNull(model.hmaAlert)
        assertEquals(DetectorStatus.warning(), model.methodRows.single { it.label == label }.status)
        assertEquals(DetectorStatus.warning(), model.cardCopy.methodRows.single { it.label == typedLabel }.status)
    }

    @Test fun `control mismatch partial and unavailable states remain incomplete`() {
        val cases = listOf(
            PackageInstallerProbeReport(PackageInstallerProbeState.CONTROL_MISMATCH, 0, 5) to "did not agree",
            PackageInstallerProbeReport(PackageInstallerProbeState.PARTIAL, 2, 5, 1) to "evaluated 2 of 5",
            PackageInstallerProbeReport(PackageInstallerProbeState.UNAVAILABLE, 0, 5) to "unavailable",
        )
        for ((probe, summaryFragment) in cases) {
            val model = mapper.map(report(probe = probe))
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), model.status)
            assertEquals("PackageInstaller probe incomplete", model.verdict)
            assertTrue(model.summary.contains(summaryFragment))
            assertEquals(model.verdict, model.toDetectorReport().verdict)
            assertEquals(UiText.Message(Key.VERDICT_INSTALLER_INCOMPLETE), model.typedCopy.verdict)
            val expectedSummary = when (probe.state) {
                PackageInstallerProbeState.CONTROL_MISMATCH -> UiText.Message(Key.SUMMARY_INSTALLER_CONTROL_MISMATCH)
                PackageInstallerProbeState.PARTIAL ->
                    UiText.Message(Key.SUMMARY_INSTALLER_PARTIAL, listOf(TextArg.Count(2), TextArg.Count(5)))
                PackageInstallerProbeState.UNAVAILABLE -> UiText.Message(Key.SUMMARY_INSTALLER_UNAVAILABLE)
                else -> error("Unexpected test state ${probe.state}")
            }
            assertEquals(listOf(expectedSummary), model.typedCopy.summaryParagraphs)
            val row = model.methodRows.single { it.label == label }
            val typedRow = model.cardCopy.methodRows.single { it.label == typedLabel }
            assertEquals(row.status, typedRow.status)
            if (probe.state == PackageInstallerProbeState.PARTIAL) {
                val counts = listOf(TextArg.Count(2), TextArg.Count(5))
                assertEquals(UiText.Message(Key.INSTALLER_PARTIAL, counts), typedRow.value)
                assertEquals(UiText.Message(Key.INSTALLER_DETAIL_PARTIAL, counts + TextArg.Count(1)), typedRow.detail)
            }
            assertEquals(
                if (probe.state == PackageInstallerProbeState.UNAVAILABLE) {
                    DetectorStatus.info(InfoKind.ERROR)
                } else {
                    DetectorStatus.info(InfoKind.SUPPORT)
                },
                row.status,
            )
        }
    }

    @Test fun `unsupported probe stays all clear and shows its row`() {
        val model = mapper.map(
            report(probe = PackageInstallerProbeReport(PackageInstallerProbeState.UNSUPPORTED, 0, 5)),
        )
        assertEquals(DetectorStatus.allClear(), model.status)
        assertEquals("No known risky packages", model.verdict)
        val row = model.methodRows.single { it.label == label }
        assertEquals("Unsupported", row.value)
        val typedRow = model.cardCopy.methodRows.single { it.label == typedLabel }
        assertEquals(UiText.Message(Key.INSTALLER_UNSUPPORTED), typedRow.value)
        assertEquals(row.status, typedRow.status)
        assertEquals(UiText.Message(Key.VERDICT_NO_RISKY), model.typedCopy.verdict)
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), row.status)
        assertTrue(row.detail.orEmpty().contains("API 34"))
    }

    @Test fun `not collected probe does not add a row or change existing clean result`() {
        val model = mapper.map(report())
        assertEquals(DetectorStatus.allClear(), model.status)
        assertTrue(model.methodRows.none { it.label == label })
        assertTrue(model.cardCopy.methodRows.none { it.label == typedLabel })
    }

    private fun report(
        probe: PackageInstallerProbeReport = PackageInstallerProbeReport(),
        findings: List<DangerousAppFinding> = emptyList(),
        hidden: List<DangerousAppFinding> = emptyList(),
    ) = DangerousAppsReport(
        stage = DangerousAppsStage.READY,
        packageVisibility = DangerousPackageVisibility.FULL,
        packageManagerVisibleCount = 200,
        suspiciousLowPmInventory = false,
        suspiciousSharedStorageDenied = false,
        targets = DangerousAppsCatalog.targets,
        findings = findings,
        hiddenFromPackageManager = hidden,
        probesRan = if (probe.state in setOf(
                PackageInstallerProbeState.AVAILABLE,
                PackageInstallerProbeState.PARTIAL,
                PackageInstallerProbeState.CONTROL_MISMATCH,
                PackageInstallerProbeState.UNAVAILABLE,
            )
        ) {
            listOf(DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION)
        } else {
            emptyList()
        },
        packageChangeHistory = PackageChangeHistory(PackageChangeHistoryState.AVAILABLE),
        thanoxIpc = ThanoxIpcReport(ThanoxIpcState.NOT_OBSERVED),
        packageInstallerProbe = probe,
    )
}
