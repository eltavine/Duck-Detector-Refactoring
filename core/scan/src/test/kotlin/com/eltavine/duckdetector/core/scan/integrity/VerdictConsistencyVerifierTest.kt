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

package com.eltavine.duckdetector.core.scan.integrity

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.core.report.ReportFact
import com.eltavine.duckdetector.core.report.ReportRow
import com.eltavine.duckdetector.core.scan.DetectorSummary
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VerdictConsistencyVerifierTest {

    private val hmacPort = FakeSealPort()

    @Test
    fun `seal and verify pass for consistent summary export and identity-excluded block`() {
        val epoch = ScanEpoch.begin(500L)
        val report = sampleReport(DetectionSeverity.DANGER)
        val auditBlock = ReportBlock.Rows("Card integrity observations", listOf(ReportRow("ART", "Clean")))
        val withAudit = DetectorReport(report.title, report.verdict, report.severity, report.quickFacts, report.blocks + auditBlock)
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim("probe", epoch, DetectorStatus.danger(), report, hmacPort)

        assertEquals(IntegrityCheckOutcome.VERIFIED, VerdictConsistencyVerifier.verifySummary(summary("probe", DetectorStatus.danger(), claim), hmacPort))
        assertEquals(IntegrityCheckOutcome.VERIFIED, VerdictConsistencyVerifier.verifyExport(claim, report, hmacPort))
        assertArrayEquals(CanonicalReportDigest.sha256(report), CanonicalReportDigest.sha256(withAudit, excludeBlock = auditBlock))
        assertFalse(CanonicalReportDigest.sha256(report).contentEquals(CanonicalReportDigest.sha256(withAudit)))
    }

    @Test
    fun `status report witness epoch and native floor mismatches are never masked by unavailable`() {
        val epoch = ScanEpoch.begin(500L)
        val dangerReport = sampleReport(DetectionSeverity.DANGER)
        val unsealedClaim = VerdictConsistencyVerifier.sealAndBuildClaim("probe", epoch, DetectorStatus.danger(), dangerReport, VerdictSealPort.Unavailable)
        val sealedClaim = VerdictConsistencyVerifier.sealAndBuildClaim("probe", epoch, DetectorStatus.warning(), sampleReport(DetectionSeverity.WARNING), hmacPort)

        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, VerdictConsistencyVerifier.verifySummary(summary("probe", DetectorStatus.allClear(), unsealedClaim), VerdictSealPort.Unavailable))
        assertEquals(IntegrityCheckOutcome.MISMATCH_REPORT, VerdictConsistencyVerifier.verifyExport(unsealedClaim, sampleReport(DetectionSeverity.ALL_CLEAR), VerdictSealPort.Unavailable))
        assertEquals(IntegrityCheckOutcome.MISMATCH_EPOCH, VerdictConsistencyVerifier.verifySummary(summary("other", DetectorStatus.warning(), sealedClaim), hmacPort))

        val flippedTag = sealedClaim.witnessTag.also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        val forged = VerdictClaim(sealedClaim.detectorKey, sealedClaim.epochId, sealedClaim.epochStartedNanos, sealedClaim.packedVerdict, sealedClaim.reportSeverityCode, sealedClaim.reportDigest, flippedTag)
        assertEquals(IntegrityCheckOutcome.MISMATCH_WITNESS, VerdictConsistencyVerifier.verifySummary(summary("probe", DetectorStatus.warning(), forged), hmacPort))

        val downgradePort = FakeSealPort(available = false, nativeBits = VerdictSealPort.NATIVE_DOWNGRADED)
        assertEquals(IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR, VerdictConsistencyVerifier.verifySummary(summary("probe", DetectorStatus.danger(), unsealedClaim), downgradePort))
        assertEquals(IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR, VerdictConsistencyVerifier.verifyExport(unsealedClaim, dangerReport, downgradePort))
    }

    @Test
    fun `canary failure and pre-describe domain mismatch both trigger mismatch status`() {
        assertTrue(VerdictConsistencyVerifier.isDetectorStatusConstructorConsistent())
        assertTrue(VerdictConsistencyVerifier.isCoreContractsConsistent())
        val epoch = ScanEpoch.begin(900L)
        val cleanReport = sampleReport(DetectionSeverity.ALL_CLEAR)
        val cleanClaim = VerdictConsistencyVerifier.sealAndBuildClaim("alpha", epoch, DetectorStatus.allClear(), cleanReport, hmacPort)
        val cleanSummary = summary("alpha", DetectorStatus.allClear(), cleanClaim)

        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, VerdictConsistencyVerifier.verifySummary(cleanSummary, hmacPort, statusCanary = { false }))
        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, VerdictConsistencyVerifier.verifyExport(cleanClaim, cleanReport, hmacPort, statusCanary = { false }))
        val brokenOverview = VerdictConsistencyVerifier.evaluateOverview(listOf(cleanSummary), hmacPort, statusCanary = { false })
        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, brokenOverview.outcome)
        assertTrue(brokenOverview.hasTamperEvidence)
        assertTrue(brokenOverview.flaggedDetectorKeys.contains("detector_status_contract"))

        val domainClaim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "alpha",
            epoch = epoch,
            status = DetectorStatus.allClear(),
            exportedReport = cleanReport,
            sealPort = hmacPort,
            expectedPackedVerdict = PackedVerdict.DANGER,
        )
        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, VerdictConsistencyVerifier.verifySummary(summary("alpha", DetectorStatus.allClear(), domainClaim), hmacPort))
        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, VerdictConsistencyVerifier.verifyExport(domainClaim, cleanReport, hmacPort))
    }

    @Test
    fun `not evaluated unavailable and audit review states remain distinguishable`() {
        assertEquals(IntegrityCheckOutcome.NOT_EVALUATED, VerdictConsistencyVerifier.verifySummary(summary("probe", DetectorStatus.info(InfoKind.SUPPORT), null), hmacPort))
        assertEquals(ConsistencyReport.notEvaluated(), VerdictConsistencyVerifier.evaluateOverview(emptyList(), hmacPort))

        val epoch = ScanEpoch.begin(500L)
        val report = sampleReport(DetectionSeverity.ALL_CLEAR)
        val claimA = VerdictConsistencyVerifier.sealAndBuildClaim("a", epoch, DetectorStatus.allClear(), report, VerdictSealPort.Unavailable)
        val claimB = VerdictConsistencyVerifier.sealAndBuildClaim("b", epoch, DetectorStatus.allClear(), report, VerdictSealPort.Unavailable)
        val artFlagged = summary("a", DetectorStatus.allClear(), claimA, auditFlagged = true)
        val unverified = summary("b", DetectorStatus.allClear(), claimB)

        assertEquals(IntegrityCheckOutcome.AUDIT_REVIEW, VerdictConsistencyVerifier.verifySummary(artFlagged, VerdictSealPort.Unavailable))
        assertEquals(IntegrityCheckOutcome.UNAVAILABLE, VerdictConsistencyVerifier.verifySummary(unverified, VerdictSealPort.Unavailable))

        val overview = VerdictConsistencyVerifier.evaluateOverview(listOf(artFlagged, unverified), VerdictSealPort.Unavailable)
        assertEquals(IntegrityCheckOutcome.AUDIT_REVIEW, overview.outcome)
        assertTrue(overview.hasTamperEvidence)
        assertEquals(listOf("a"), overview.flaggedDetectorKeys)
        assertEquals(1, overview.artAuditFlaggedCount)
        assertEquals(1, overview.unavailableCount)
    }

    private fun sampleReport(severity: DetectionSeverity): DetectorReport = DetectorReport(
        title = "Probe",
        verdict = "Verdict",
        severity = severity,
        quickFacts = listOf(ReportFact("Key", "Value")),
        blocks = listOf(ReportBlock.Rows("Rows", listOf(ReportRow("Row", "Val", "note")))),
    )

    private fun summary(
        id: String,
        status: DetectorStatus,
        claim: VerdictClaim?,
        auditFlagged: Boolean = false,
    ): DetectorSummary = DetectorSummary(
        id = DetectorId(id),
        title = id,
        status = status,
        headline = "Verdict",
        summary = "summary",
        ready = true,
        claim = claim,
        auditFlagged = auditFlagged,
    )

    private class FakeSealPort(
        private val available: Boolean = true,
        private val nativeBits: Int = VerdictSealPort.NATIVE_OK,
    ) : VerdictSealPort {
        override val isAvailable: Boolean = available
        private val key = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)

        override fun sign(payload: ByteArray): ByteArray? = if (available) hmac(payload) else null

        override fun verify(payload: ByteArray, tag: ByteArray): Boolean? =
            if (available) MessageDigest.isEqual(hmac(payload), tag) else null

        override fun reconcileNative(detectorKey: String, epochId: Long, claimedPackedVerdict: Int): Int = nativeBits

        private fun hmac(payload: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(payload)
        }
    }
}
