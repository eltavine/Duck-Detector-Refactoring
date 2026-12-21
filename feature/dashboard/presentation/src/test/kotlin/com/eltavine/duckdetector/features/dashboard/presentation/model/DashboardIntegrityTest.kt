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
    fun `clean verified overview sets highlight flags and omits integrity export block`() {
        val epoch = ScanEpoch.begin(1_000L)
        val cleanReport = report("Alpha", DetectionSeverity.ALL_CLEAR)
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim("alpha", epoch, DetectorStatus.allClear(), cleanReport, sealPort)
        val cleanSummary = DetectorSummary(DetectorId("alpha"), "Alpha", DetectorStatus.allClear(), "Clean", "summary", ready = true, claim = claim)
        val overview = buildDashboardOverview(listOf(cleanSummary), sealPort = sealPort)

        assertEquals(IntegrityCheckOutcome.VERIFIED, overview.integrity.outcome)
        assertFalse(overview.integrity.hasTamperEvidence)
        assertEquals(false, overview.metrics.single { it.metric == DashboardOverviewMetric.DANGER }.isHighlighted)
        assertEquals(true, overview.metrics.single { it.metric == DashboardOverviewMetric.READY }.isHighlighted)

        val rendered = DashboardReportRenderer.render(
            DashboardExport(header, overview, buildDashboardFindings(listOf(cleanSummary)), listOf(cleanReport), device, overview.integrity),
        )
        assertFalse(rendered.contains("[INTEGRITY VERIFICATION]"))
    }

    @Test
    fun `tampered summary split-brain export and broken canary all emit integrity verification block`() {
        val epoch = ScanEpoch.begin(2_000L)
        val dangerReport = report("Alpha", DetectionSeverity.DANGER)
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim("alpha", epoch, DetectorStatus.danger(), dangerReport, sealPort)
        val downgraded = DetectorSummary(DetectorId("alpha"), "Alpha", DetectorStatus.allClear(), "Clean", "summary", ready = true, claim = claim, auditFlagged = true)
        val overview = buildDashboardOverview(listOf(downgraded), sealPort = sealPort)
        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, overview.integrity.outcome)
        assertTrue(overview.integrity.hasTamperEvidence)
        assertEquals(listOf("alpha"), overview.integrity.flaggedDetectorKeys)

        val tamperedRendered = DashboardReportRenderer.render(
            DashboardExport(header, overview, buildDashboardFindings(listOf(downgraded)), listOf(dangerReport), device, overview.integrity),
        )
        assertTrue(tamperedRendered.contains("[INTEGRITY VERIFICATION]"))
        assertTrue(tamperedRendered.contains("MISMATCH_STATUS"))
        assertTrue(tamperedRendered.contains("ART Observations : 1 flagged"))

        val cleanOverview = buildDashboardOverview(listOf(DetectorSummary(DetectorId("alpha"), "Alpha", DetectorStatus.allClear(), "Clean", "summary", ready = true)))
        val splitBrainRendered = DashboardReportRenderer.render(
            DashboardExport(header, cleanOverview, emptyList(), listOf(dangerReport), device, integrity = null),
        )
        assertTrue(splitBrainRendered.indexOf("EXECUTIVE SUMMARY") in 0 until splitBrainRendered.indexOf("[INTEGRITY VERIFICATION]"))
        assertTrue(splitBrainRendered.contains("Overview Check"))

        val canaryRendered = DashboardReportRenderer.render(
            DashboardExport(header, cleanOverview, emptyList(), listOf(report("Alpha", DetectionSeverity.ALL_CLEAR)), device, integrity = null),
            statusConstructorConsistent = false,
        )
        assertTrue(canaryRendered.contains("[INTEGRITY VERIFICATION]"))
        assertTrue(canaryRendered.contains("Status Contract"))
    }

    private fun report(title: String, severity: DetectionSeverity) =
        DetectorReport(title, "Verdict", severity, emptyList(), emptyList())

    private class FakeSealPort : VerdictSealPort {
        override val isAvailable: Boolean = true
        private val key = byteArrayOf(4, 8, 15, 16, 23, 42)
        override fun sign(payload: ByteArray): ByteArray = hmac(payload)
        override fun verify(payload: ByteArray, tag: ByteArray): Boolean = MessageDigest.isEqual(hmac(payload), tag)
        override fun reconcileNative(detectorKey: String, epochId: Long, claimedPackedVerdict: Int): Int = VerdictSealPort.NATIVE_OK
        private fun hmac(payload: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(payload)
    }
}
