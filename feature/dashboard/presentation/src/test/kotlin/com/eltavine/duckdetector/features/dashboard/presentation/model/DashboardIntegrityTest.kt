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
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.report.DeviceReport
import com.eltavine.duckdetector.core.report.ReportDeviceIdentity
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.core.scan.integrity.VerdictConsistencyVerifier
import com.eltavine.duckdetector.core.scan.integrity.VerdictSealPort
import com.eltavine.duckdetector.features.dashboard.presentation.export.DashboardExport
import com.eltavine.duckdetector.features.dashboard.presentation.export.DashboardReportRenderer
import com.eltavine.duckdetector.features.dashboard.presentation.export.ExportHeader
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DashboardIntegrityTest {

    private val sealPort = FakeSealPort()
    private val header = ExportHeader("1.0", 1, "abc", "2026-01-01", "2026-01-01 00:00:00 (UTC)")
    private val device = DeviceReport(ReportDeviceIdentity("Google", "Pixel", "15", "35"), emptyList(), emptyList())

    @Test
    fun `consistent unsealed export omits integrity verification block`() {
        val summary = DetectorSummary(
            id = DetectorId("alpha"),
            title = "Alpha",
            status = DetectorStatus.allClear(),
            headline = "Clean",
            summary = "No findings",
            ready = true,
        )
        val overview = buildDashboardOverview(listOf(summary))
        val rendered = DashboardReportRenderer.render(
            DashboardExport(
                header = header,
                overview = overview,
                topFindings = buildDashboardFindings(listOf(summary)),
                detectors = listOf(report("Alpha", DetectionSeverity.ALL_CLEAR)),
                device = device,
                integrity = null,
            ),
        )

        assertFalse(rendered.contains("[INTEGRITY VERIFICATION]"))
        assertFalse(overview.integrity.hasTamperEvidence)
        assertEquals(IntegrityCheckOutcome.NOT_EVALUATED, overview.integrity.outcome)
    }

    @Test
    fun `metric highlight flags reflect integer counts independent of status`() {
        val overview = buildDashboardOverview(
            contributions = listOf(
                DetectorSummary(DetectorId("a"), "A", DetectorStatus.danger(), "", "", ready = true),
                DetectorSummary(DetectorId("b"), "B", DetectorStatus.allClear(), "", "", ready = false),
            ),
        )

        assertEquals(true, overview.metrics.single { it.metric == DashboardOverviewMetric.DANGER }.isHighlighted)
        assertEquals(false, overview.metrics.single { it.metric == DashboardOverviewMetric.WARNING }.isHighlighted)
        assertEquals(true, overview.metrics.single { it.metric == DashboardOverviewMetric.READY }.isHighlighted)
        assertEquals(true, overview.metrics.single { it.metric == DashboardOverviewMetric.PENDING }.isHighlighted)
    }

    @Test
    fun `verified overview stays clean without emitting integrity block`() {
        val epoch = ScanEpoch.begin(1_000L)
        val detectorReport = report("Alpha", DetectionSeverity.ALL_CLEAR)
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "alpha",
            epoch = epoch,
            status = DetectorStatus.allClear(),
            exportedReport = detectorReport,
            sealPort = sealPort,
        )
        val summary = DetectorSummary(
            id = DetectorId("alpha"),
            title = "Alpha",
            status = DetectorStatus.allClear(),
            headline = "Clean",
            summary = "summary",
            ready = true,
            claim = claim,
        )
        val overview = buildDashboardOverview(listOf(summary), sealPort = sealPort)
        val rendered = DashboardReportRenderer.render(
            DashboardExport(header, overview, buildDashboardFindings(listOf(summary)), listOf(detectorReport), device, overview.integrity),
        )

        assertEquals(IntegrityCheckOutcome.VERIFIED, overview.integrity.outcome)
        assertEquals(1, overview.integrity.verifiedCount)
        assertFalse(overview.integrity.hasTamperEvidence)
        assertFalse(rendered.contains("[INTEGRITY VERIFICATION]"))
    }

    @Test
    fun `tampered summary surfaces mismatch status in overview and rendered export`() {
        val epoch = ScanEpoch.begin(2_000L)
        val dangerReport = report("Alpha", DetectionSeverity.DANGER)
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "alpha",
            epoch = epoch,
            status = DetectorStatus.danger(),
            exportedReport = dangerReport,
            sealPort = sealPort,
        )
        val downgraded = DetectorSummary(
            id = DetectorId("alpha"),
            title = "Alpha",
            status = DetectorStatus.allClear(),
            headline = "Clean",
            summary = "summary",
            ready = true,
            claim = claim,
            auditFlagged = true,
            stackMismatch = true,
        )
        val overview = buildDashboardOverview(listOf(downgraded), sealPort = sealPort)
        val rendered = DashboardReportRenderer.render(
            DashboardExport(header, overview, buildDashboardFindings(listOf(downgraded)), listOf(dangerReport), device, overview.integrity),
        )

        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, overview.integrity.outcome)
        assertTrue(overview.integrity.hasTamperEvidence)
        assertEquals(listOf("alpha"), overview.integrity.flaggedDetectorKeys)
        assertTrue(rendered.contains("[INTEGRITY VERIFICATION]"))
        assertTrue(rendered.contains("MISMATCH_STATUS"))
        assertTrue(rendered.contains("alpha"))
        assertTrue(rendered.contains("ART Observations : 1 flagged"))
        assertTrue(rendered.contains("Stack Resolution : 1 mismatch"))
    }

    @Test
    fun `split-brain export with ok overview and danger report emits integrity verification block`() {
        val cleanSummary = DetectorSummary(
            id = DetectorId("alpha"),
            title = "Alpha",
            status = DetectorStatus.allClear(),
            headline = "Clean",
            summary = "summary",
            ready = true,
        )
        val overview = buildDashboardOverview(listOf(cleanSummary))
        assertEquals(OverviewVerdict.OK, overview.verdict)

        val rendered = DashboardReportRenderer.render(
            DashboardExport(
                header = header,
                overview = overview,
                topFindings = buildDashboardFindings(listOf(cleanSummary)),
                detectors = listOf(report("Alpha", DetectionSeverity.DANGER)),
                device = device,
                integrity = null,
            ),
        )

        val executiveIndex = rendered.indexOf("EXECUTIVE SUMMARY")
        val integrityIndex = rendered.indexOf("[INTEGRITY VERIFICATION]")
        val findingsIndex = rendered.indexOf("TOP FINDINGS")
        assertTrue(executiveIndex in 0 until integrityIndex)
        assertTrue(integrityIndex < findingsIndex)
        assertTrue(rendered.contains("Overview Check"))
    }

    @Test
    fun `broken detector status constructor emits integrity verification block in rendered export`() {
        val cleanSummary = DetectorSummary(
            id = DetectorId("alpha"),
            title = "Alpha",
            status = DetectorStatus.allClear(),
            headline = "Clean",
            summary = "summary",
            ready = true,
        )
        val overview = buildDashboardOverview(listOf(cleanSummary))
        val export = DashboardExport(
            header = header,
            overview = overview,
            topFindings = buildDashboardFindings(listOf(cleanSummary)),
            detectors = listOf(report("Alpha", DetectionSeverity.ALL_CLEAR)),
            device = device,
            integrity = null,
        )

        val rendered = DashboardReportRenderer.render(export, statusConstructorConsistent = false)
        assertTrue(rendered.contains("[INTEGRITY VERIFICATION]"))
        assertTrue(rendered.contains("Status Contract"))
    }

    private fun report(title: String, severity: DetectionSeverity): DetectorReport = DetectorReport(
        title = title,
        verdict = "Verdict",
        severity = severity,
        quickFacts = emptyList(),
        blocks = emptyList(),
    )

    private class FakeSealPort : VerdictSealPort {
        override val isAvailable: Boolean = true
        private val key = byteArrayOf(4, 8, 15, 16, 23, 42)

        override fun sign(payload: ByteArray): ByteArray = hmac(payload)

        override fun verify(payload: ByteArray, tag: ByteArray): Boolean =
            MessageDigest.isEqual(hmac(payload), tag)

        override fun reconcileNative(detectorKey: String, epochId: Long, claimedPackedVerdict: Int): Int =
            VerdictSealPort.NATIVE_OK

        private fun hmac(payload: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(payload)
        }
    }
}
