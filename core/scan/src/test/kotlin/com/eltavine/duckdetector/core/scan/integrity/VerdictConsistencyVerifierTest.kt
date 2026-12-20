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

    private val hmacPort = FakeHmacSealPort(key = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8))

    @Test
    fun `packed verdict encodes all status variants distinctly`() {
        assertEquals(PackedVerdict.INFO_SUPPORT, PackedVerdict.fromStatus(DetectorStatus.info(InfoKind.SUPPORT)))
        assertEquals(PackedVerdict.INFO_ERROR, PackedVerdict.fromStatus(DetectorStatus.info(InfoKind.ERROR)))
        assertEquals(PackedVerdict.ALL_CLEAR, PackedVerdict.fromStatus(DetectorStatus.allClear()))
        assertEquals(PackedVerdict.WARNING, PackedVerdict.fromStatus(DetectorStatus.warning()))
        assertEquals(PackedVerdict.DANGER, PackedVerdict.fromStatus(DetectorStatus.danger()))
        assertEquals(PackedVerdict.INFO_SUPPORT, PackedVerdict.fromSeverity(DetectionSeverity.INFO))
        assertEquals(PackedVerdict.INFO_ERROR, PackedVerdict.fromSeverity(DetectionSeverity.INFO, InfoKind.ERROR))
    }

    @Test
    fun `verdict claim copies byte arrays defensively on write and read`() {
        val digest = byteArrayOf(10, 20, 30)
        val tag = byteArrayOf(40, 50, 60)
        val claim = VerdictClaim("probe", 1L, 100L, PackedVerdict.DANGER, PackedVerdict.DANGER, digest, tag)

        digest[0] = 99
        tag[0] = 99
        val readDigest = claim.reportDigest
        val readTag = claim.witnessTag
        readDigest[1] = 88
        readTag[1] = 88

        assertArrayEquals(byteArrayOf(10, 20, 30), claim.reportDigest)
        assertArrayEquals(byteArrayOf(40, 50, 60), claim.witnessTag)
    }

    @Test
    fun `canonical digest distinguishes null vs empty detail and excludes requested block by identity`() {
        val base = sampleReport(detail = null)
        val emptyDetail = sampleReport(detail = "")
        val auditBlock = ReportBlock.Rows("Card integrity observations", listOf(ReportRow("ART", "Clean")))
        val distinctSameTitleBlock = ReportBlock.Rows("Card integrity observations", listOf(ReportRow("ART", "Clean")))
        val withAudit = DetectorReport(
            title = base.title,
            verdict = base.verdict,
            severity = base.severity,
            quickFacts = base.quickFacts,
            blocks = base.blocks + auditBlock,
        )

        assertFalse(CanonicalReportDigest.sha256(base).contentEquals(CanonicalReportDigest.sha256(emptyDetail)))
        assertArrayEquals(
            CanonicalReportDigest.sha256(base),
            CanonicalReportDigest.sha256(withAudit, excludeBlock = auditBlock),
        )
        assertFalse(
            CanonicalReportDigest.sha256(base)
                .contentEquals(CanonicalReportDigest.sha256(withAudit, excludeBlock = distinctSameTitleBlock)),
        )
        assertFalse(CanonicalReportDigest.sha256(base).contentEquals(CanonicalReportDigest.sha256(withAudit)))
    }

    @Test
    fun `seal and verify pass for consistent summary and export`() {
        val epoch = ScanEpoch.begin(500L)
        val report = sampleReport(severity = DetectionSeverity.DANGER)
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "probe",
            epoch = epoch,
            status = DetectorStatus.danger(),
            exportedReport = report,
            sealPort = hmacPort,
        )
        val summary = summary(id = "probe", status = DetectorStatus.danger(), claim = claim)

        assertEquals(IntegrityCheckOutcome.VERIFIED, VerdictConsistencyVerifier.verifySummary(summary, hmacPort))
        assertEquals(IntegrityCheckOutcome.VERIFIED, VerdictConsistencyVerifier.verifyExport(claim, report, hmacPort))
    }

    @Test
    fun `null claim reports not evaluated`() {
        val summary = summary(id = "probe", status = DetectorStatus.allClear(), claim = null)
        assertEquals(IntegrityCheckOutcome.NOT_EVALUATED, VerdictConsistencyVerifier.verifySummary(summary, hmacPort))
        assertEquals(ConsistencyReport.notEvaluated(), VerdictConsistencyVerifier.evaluateOverview(emptyList(), hmacPort))
    }

    @Test
    fun `status mismatch and report mismatch are never masked by unavailable seal port`() {
        val epoch = ScanEpoch.begin(500L)
        val dangerReport = sampleReport(severity = DetectionSeverity.DANGER)
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "probe",
            epoch = epoch,
            status = DetectorStatus.danger(),
            exportedReport = dangerReport,
            sealPort = VerdictSealPort.Unavailable,
        )
        val downgradedSummary = summary(id = "probe", status = DetectorStatus.allClear(), claim = claim)
        val cleanReport = sampleReport(severity = DetectionSeverity.ALL_CLEAR)

        assertEquals(
            IntegrityCheckOutcome.MISMATCH_STATUS,
            VerdictConsistencyVerifier.verifySummary(downgradedSummary, VerdictSealPort.Unavailable),
        )
        assertEquals(
            IntegrityCheckOutcome.MISMATCH_REPORT,
            VerdictConsistencyVerifier.verifyExport(claim, cleanReport, VerdictSealPort.Unavailable),
        )

        val infoErrorClaim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "probe",
            epoch = epoch,
            status = DetectorStatus.info(InfoKind.ERROR),
            exportedReport = sampleReport(severity = DetectionSeverity.INFO),
            sealPort = VerdictSealPort.Unavailable,
        )
        assertEquals(
            IntegrityCheckOutcome.MISMATCH_STATUS,
            VerdictConsistencyVerifier.verifySummary(
                summary(id = "probe", status = DetectorStatus.info(InfoKind.SUPPORT), claim = infoErrorClaim),
                VerdictSealPort.Unavailable,
            ),
        )
    }

    @Test
    fun `native floor mismatch overrides unavailable port and witness checks`() {
        val epoch = ScanEpoch.begin(500L)
        val report = sampleReport(severity = DetectionSeverity.ALL_CLEAR)
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "probe",
            epoch = epoch,
            status = DetectorStatus.allClear(),
            exportedReport = report,
            sealPort = VerdictSealPort.Unavailable,
        )
        val unavailableWithNativeDowngrade = object : VerdictSealPort {
            override val isAvailable: Boolean = false
            override fun sign(payload: ByteArray): ByteArray? = null
            override fun verify(payload: ByteArray, tag: ByteArray): Boolean? = null
            override fun reconcileNative(detectorKey: String, epochId: Long, claimedPackedVerdict: Int): Int =
                VerdictSealPort.NATIVE_DOWNGRADED
        }
        val selfTextTampered = object : VerdictSealPort {
            override val isAvailable: Boolean = false
            override fun sign(payload: ByteArray): ByteArray? = null
            override fun verify(payload: ByteArray, tag: ByteArray): Boolean? = null
            override fun reconcileNative(detectorKey: String, epochId: Long, claimedPackedVerdict: Int): Int =
                VerdictSealPort.NATIVE_SELF_TEXT_TAMPERED
        }
        val summary = summary(id = "probe", status = DetectorStatus.allClear(), claim = claim)

        assertEquals(
            IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR,
            VerdictConsistencyVerifier.verifySummary(summary, unavailableWithNativeDowngrade),
        )
        assertEquals(
            IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR,
            VerdictConsistencyVerifier.verifyExport(claim, report, selfTextTampered),
        )
    }

    @Test
    fun `flipped or stripped witness tag and swapped detector key fail explicitly`() {
        val epoch = ScanEpoch.begin(500L)
        val report = sampleReport(severity = DetectionSeverity.WARNING)
        val valid = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "probe",
            epoch = epoch,
            status = DetectorStatus.warning(),
            exportedReport = report,
            sealPort = hmacPort,
        )
        val flippedTag = valid.witnessTag.also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        val forged = VerdictClaim(
            detectorKey = valid.detectorKey,
            epochId = valid.epochId,
            epochStartedNanos = valid.epochStartedNanos,
            packedVerdict = valid.packedVerdict,
            reportSeverityCode = valid.reportSeverityCode,
            reportDigest = valid.reportDigest,
            witnessTag = flippedTag,
        )
        val stripped = VerdictClaim(
            detectorKey = valid.detectorKey,
            epochId = valid.epochId,
            epochStartedNanos = valid.epochStartedNanos,
            packedVerdict = valid.packedVerdict,
            reportSeverityCode = valid.reportSeverityCode,
            reportDigest = valid.reportDigest,
            witnessTag = ByteArray(0),
        )
        val zeroEpoch = VerdictClaim(
            detectorKey = valid.detectorKey,
            epochId = 0L,
            epochStartedNanos = valid.epochStartedNanos,
            packedVerdict = valid.packedVerdict,
            reportSeverityCode = valid.reportSeverityCode,
            reportDigest = valid.reportDigest,
            witnessTag = valid.witnessTag,
        )

        assertEquals(
            IntegrityCheckOutcome.MISMATCH_WITNESS,
            VerdictConsistencyVerifier.verifySummary(summary("probe", DetectorStatus.warning(), forged), hmacPort),
        )
        assertEquals(
            IntegrityCheckOutcome.MISMATCH_WITNESS,
            VerdictConsistencyVerifier.verifyExport(stripped, report, hmacPort),
        )
        assertEquals(
            IntegrityCheckOutcome.MISMATCH_EPOCH,
            VerdictConsistencyVerifier.verifySummary(summary("other", DetectorStatus.warning(), valid), hmacPort),
        )
        assertEquals(
            IntegrityCheckOutcome.MISMATCH_EPOCH,
            VerdictConsistencyVerifier.verifyExport(zeroEpoch, report, hmacPort),
        )
    }

    @Test
    fun `audit observations report audit review without masking stronger mismatches or hiding behind unavailable`() {
        val epoch = ScanEpoch.begin(500L)
        val report = sampleReport(severity = DetectionSeverity.ALL_CLEAR)
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "probe",
            epoch = epoch,
            status = DetectorStatus.allClear(),
            exportedReport = report,
            sealPort = VerdictSealPort.Unavailable,
        )
        val artOnly = summary(
            id = "probe",
            status = DetectorStatus.allClear(),
            claim = claim,
            auditFlagged = true,
        )
        val cleanUnavailable = summary(
            id = "probe_b",
            status = DetectorStatus.allClear(),
            claim = VerdictConsistencyVerifier.sealAndBuildClaim(
                detectorKey = "probe_b",
                epoch = epoch,
                status = DetectorStatus.allClear(),
                exportedReport = report,
                sealPort = VerdictSealPort.Unavailable,
            ),
        )

        assertEquals(
            IntegrityCheckOutcome.AUDIT_REVIEW,
            VerdictConsistencyVerifier.verifySummary(artOnly, VerdictSealPort.Unavailable),
        )
        assertEquals(
            IntegrityCheckOutcome.UNAVAILABLE,
            VerdictConsistencyVerifier.verifySummary(cleanUnavailable, VerdictSealPort.Unavailable),
        )

        val overview = VerdictConsistencyVerifier.evaluateOverview(
            listOf(artOnly, cleanUnavailable),
            VerdictSealPort.Unavailable,
        )
        assertEquals(IntegrityCheckOutcome.AUDIT_REVIEW, overview.outcome)
        assertTrue(overview.hasTamperEvidence)
        assertEquals(listOf("probe"), overview.flaggedDetectorKeys)
        assertEquals(1, overview.artAuditFlaggedCount)
        assertEquals(0, overview.stackMismatchCount)
        assertEquals(1, overview.unavailableCount)
        assertEquals(0, overview.verifiedCount)
    }

    @Test
    fun `overview preserves pre-detected mismatch outcome and aggregates counts`() {
        val epoch = ScanEpoch.begin(900L)
        val report = sampleReport(severity = DetectionSeverity.DANGER)
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "alpha",
            epoch = epoch,
            status = DetectorStatus.danger(),
            exportedReport = report,
            sealPort = hmacPort,
        )
        val okSummary = summary("alpha", DetectorStatus.danger(), claim)
        val preFlagged = DetectorSummary(
            id = DetectorId("beta"),
            title = "Beta",
            status = DetectorStatus.allClear(),
            headline = "Clean",
            summary = "summary",
            ready = true,
            integrityOutcome = IntegrityCheckOutcome.MISMATCH_REPORT,
            stackMismatch = true,
        )
        val overview = VerdictConsistencyVerifier.evaluateOverview(listOf(okSummary, preFlagged), hmacPort)

        assertEquals(IntegrityCheckOutcome.MISMATCH_REPORT, overview.outcome)
        assertTrue(overview.hasTamperEvidence)
        assertEquals(listOf("beta"), overview.flaggedDetectorKeys)
        assertEquals(1, overview.verifiedCount)
        assertEquals(1, overview.stackMismatchCount)
        assertEquals(0, overview.nativeDowngradeCount)
    }

    private fun sampleReport(
        severity: DetectionSeverity = DetectionSeverity.ALL_CLEAR,
        detail: String? = "note",
    ): DetectorReport = DetectorReport(
        title = "Probe",
        verdict = "Verdict",
        severity = severity,
        quickFacts = listOf(ReportFact("Key", "Value")),
        blocks = listOf(
            ReportBlock.Rows("Rows", listOf(ReportRow("Row", "Val", detail))),
            ReportBlock.Bullets("Bullets", listOf("Item")),
            ReportBlock.Verbatim("Verbatim", listOf("Line")),
        ),
    )

    private fun summary(
        id: String,
        status: DetectorStatus,
        claim: VerdictClaim?,
        auditFlagged: Boolean = false,
        stackMismatch: Boolean = false,
    ): DetectorSummary = DetectorSummary(
        id = DetectorId(id),
        title = id,
        status = status,
        headline = "Verdict",
        summary = "summary",
        ready = true,
        claim = claim,
        auditFlagged = auditFlagged,
        stackMismatch = stackMismatch,
    )

    private class FakeHmacSealPort(private val key: ByteArray) : VerdictSealPort {
        override val isAvailable: Boolean = true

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
