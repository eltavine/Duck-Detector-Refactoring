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

package com.eltavine.duckdetector.features.dashboard.presentation.model

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.report.DeviceReport
import com.eltavine.duckdetector.core.report.ReportDeviceIdentity
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.features.dashboard.presentation.export.DashboardExport
import com.eltavine.duckdetector.features.dashboard.presentation.export.DashboardReportRenderer
import com.eltavine.duckdetector.features.dashboard.presentation.export.ExportHeader
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DashboardUiStateTest {

    @Test
    fun `danger tee card status propagates to dashboard overview`() {
        val overview = buildDashboardOverview(
            contributions = listOf(
                DetectorSummary(
                    id = DetectorId("tee"),
                    title = "TEE",
                    status = DetectorStatus.danger(),
                    headline = "Attestation aligned; local probes need review",
                    summary = "ImportKey retained attestation narrative detected.",
                    ready = true,
                ),
                DetectorSummary(
                    id = DetectorId("bootloader"),
                    title = "Bootloader",
                    status = DetectorStatus.allClear(),
                    headline = "Locked",
                    summary = "Bootloader state is locked.",
                    ready = true,
                ),
            ),
        )

        assertEquals(DetectorStatus.danger(), overview.status)
        assertEquals("Danger", overview.headline)
        assertEquals("1", overview.metrics.single { it.label == "Danger" }.value)
    }

    @Test
    fun `danger contribution after warning still dominates dashboard overview`() {
        val overview = buildDashboardOverview(
            contributions = listOf(
                DetectorSummary(
                    id = DetectorId("soter"),
                    title = "Soter",
                    status = DetectorStatus.warning(),
                    headline = "Local review",
                    summary = "Soter local environment needs review.",
                    ready = true,
                ),
                DetectorSummary(
                    id = DetectorId("tee"),
                    title = "TEE",
                    status = DetectorStatus.danger(),
                    headline = "Attestation aligned; local probes need review",
                    summary = "UpdateSubcomponent stale TEE response persistence detected.",
                    ready = true,
                ),
            ),
        )

        assertEquals(DetectorStatus.danger(), overview.status)
        assertEquals("Danger", overview.headline)
        assertEquals("1", overview.metrics.single { it.label == "Danger" }.value)
    }

    @Test
    fun `top findings use compact finding detail when detector provides one`() {
        val findings = buildDashboardFindings(
            contributions = listOf(
                DetectorSummary(
                    id = DetectorId("tee"),
                    title = "TEE",
                    status = DetectorStatus.danger(),
                    headline = "Attestation aligned; local probes need review",
                    summary = "Grant self-domain certificate-chain split detected. Public: clean | Hidden: clean | Private: split.",
                    findingDetail = "Grant self-domain certificate chain diverged; open TEE details for stage diagnostics.",
                    ready = true,
                ),
            ),
        )

        assertEquals(
            "Grant self-domain certificate chain diverged; open TEE details for stage diagnostics.",
            findings.single().detail,
        )
        assertEquals(DetectorId("tee"), findings.single().detectorId)
    }
    @Test
    fun `cards order by severity then title`() {
        fun summary(id: String, title: String, status: DetectorStatus) = DetectorSummary(
            id = DetectorId(id),
            title = title,
            status = status,
            headline = "",
            summary = "",
            ready = true,
        )

        val order = dashboardCardOrder(
            listOf(
                summary("clear_b", "B clear", DetectorStatus.allClear()),
                summary("support", "Support", DetectorStatus.info(InfoKind.SUPPORT)),
                summary("clear_a", "A clear", DetectorStatus.allClear()),
                summary("error", "Error", DetectorStatus.info(InfoKind.ERROR)),
                summary("warning", "Warning", DetectorStatus.warning()),
                summary("danger", "Danger", DetectorStatus.danger()),
            ),
        )

        assertEquals(
            listOf("danger", "warning", "error", "support", "clear_a", "clear_b").map(::DetectorId),
            order,
        )
    }
    @Test
    fun `overview exposes the typed outcome its wording describes`() {
        fun summary(id: String, status: DetectorStatus, ready: Boolean) = DetectorSummary(
            id = DetectorId(id),
            title = id,
            status = status,
            headline = "",
            summary = "",
            ready = ready,
        )

        val overview = buildDashboardOverview(
            contributions = listOf(
                summary("warning_one", DetectorStatus.warning(), ready = true),
                summary("danger_one", DetectorStatus.danger(), ready = true),
                summary("clear_one", DetectorStatus.allClear(), ready = false),
            ),
        )

        assertEquals(OverviewVerdict.DANGER, overview.verdict)
        assertEquals("Danger", overview.headline)
        assertEquals(false, overview.titleDescribesCompletedScan)
    }

    @Test
    fun `export uses the overview verdict and displayed finding severity rather than rewritten statuses`() {
        val contributions = listOf(
            DetectorSummary(
                id = DetectorId("sample"),
                title = "Sample",
                status = DetectorStatus.allClear(),
                headline = "Review",
                summary = "Details",
                ready = true,
                domainVerdict = 5,
            ),
        )
        val report = DashboardReportRenderer.render(
            DashboardExport(
                header = ExportHeader("test", 1, "hash", "build", "report"),
                overview = buildDashboardOverview(contributions).copy(status = DetectorStatus.allClear()),
                topFindings = buildDashboardFindings(contributions),
                detectors = emptyList(),
                device = DeviceReport(ReportDeviceIdentity(null, null, null, null), emptyList(), emptyList()),
            ),
        )

        assertTrue(report.contains("Overall Status : [✖ DANGER] Danger"))
        assertTrue(report.contains("[✖ DANGER] Sample"))
    }

    @Test
    fun `domain verdict keeps the top cards accurate when status objects are rewritten`() {
        fun summary(id: String, domainVerdict: Int) = DetectorSummary(
            id = DetectorId(id),
            title = id,
            // A presenter hook rewrote every DetectorStatus to ALL_CLEAR.
            status = DetectorStatus.allClear(),
            headline = "$id headline",
            summary = "$id summary",
            ready = true,
            domainVerdict = domainVerdict,
        )

        val contributions = listOf(
            summary("danger_one", 5),
            summary("danger_two", 5),
            summary("warning_one", 4),
            summary("warning_two", 4),
            summary("error_one", 2),
            summary("clear_one", 3),
        )

        val overview = buildDashboardOverview(contributions)
        assertEquals(OverviewVerdict.DANGER, overview.verdict)
        assertEquals("Danger", overview.headline)
        assertEquals("2", overview.metrics.single { it.label == "Danger" }.value)
        assertEquals("2", overview.metrics.single { it.label == "Warning" }.value)
        assertEquals("6", overview.metrics.single { it.label == "Ready" }.value)
        assertEquals("0", overview.metrics.single { it.label == "Pending" }.value)
        assertEquals(listOf("danger_one", "danger_two"), overview.focusTitles)

        val findings = buildDashboardFindings(contributions)
        assertEquals(3, findings.size)
        assertEquals(
            listOf("danger_one", "danger_two", "warning_one"),
            findings.map { it.detectorTitle },
        )
        assertEquals(
            listOf(DetectionSeverity.DANGER, DetectionSeverity.DANGER, DetectionSeverity.WARNING),
            findings.map { it.displaySeverity },
        )
    }

    @Test
    fun `domain verdict zero falls back to the published status`() {
        val contributions = listOf(
            DetectorSummary(
                id = DetectorId("danger"),
                title = "Danger",
                status = DetectorStatus.danger(),
                headline = "",
                summary = "",
                ready = true,
            ),
        )

        val overview = buildDashboardOverview(contributions)
        assertEquals(OverviewVerdict.DANGER, overview.verdict)
        assertEquals("1", overview.metrics.single { it.label == "Danger" }.value)
        assertEquals(DetectionSeverity.DANGER, buildDashboardFindings(contributions).single().displaySeverity)
    }
}
