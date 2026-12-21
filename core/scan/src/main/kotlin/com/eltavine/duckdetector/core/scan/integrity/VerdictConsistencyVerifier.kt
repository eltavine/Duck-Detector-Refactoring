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
import com.eltavine.duckdetector.core.scan.DetectorSummary

/**
 * Deterministic consistency checker binding [VerdictClaim], [DetectorSummary], exported
 * [DetectorReport], and optional [VerdictSealPort] observations without comparing UI wording.
 */
public object VerdictConsistencyVerifier {
    private const val NATIVE_MISMATCH_MASK: Int =
        VerdictSealPort.NATIVE_DOWNGRADED or VerdictSealPort.NATIVE_SELF_TEXT_TAMPERED
    private const val STATUS_CONTRACT_FLAG_KEY: String = "detector_status_contract"

    /**
     * Verifies that [DetectorStatus] factory constructors preserve every severity and [InfoKind]
     * variant. Intercepting `DetectorStatus.<init>` to coerce statuses to `ALL_CLEAR` fails this
     * check deterministically with zero false positives on unmodified runtimes.
     */
    public fun isDetectorStatusConstructorConsistent(): Boolean {
        val danger = DetectorStatus.danger()
        val warning = DetectorStatus.warning()
        val infoError = DetectorStatus.info(InfoKind.ERROR)
        val infoSupport = DetectorStatus.info(InfoKind.SUPPORT)
        val clear = DetectorStatus.allClear()
        return danger.severity == DetectionSeverity.DANGER &&
            danger.infoKind == null &&
            warning.severity == DetectionSeverity.WARNING &&
            warning.infoKind == null &&
            infoError.severity == DetectionSeverity.INFO &&
            infoError.infoKind == InfoKind.ERROR &&
            infoSupport.severity == DetectionSeverity.INFO &&
            infoSupport.infoKind == InfoKind.SUPPORT &&
            clear.severity == DetectionSeverity.ALL_CLEAR &&
            clear.infoKind == null
    }

    public fun sealAndBuildClaim(
        detectorKey: String,
        epoch: ScanEpoch,
        status: DetectorStatus,
        exportedReport: DetectorReport,
        sealPort: VerdictSealPort,
        expectedPackedVerdict: Int = PackedVerdict.UNSPECIFIED,
    ): VerdictClaim {
        val packedVerdict = if (expectedPackedVerdict != PackedVerdict.UNSPECIFIED) {
            expectedPackedVerdict
        } else {
            PackedVerdict.fromStatus(status)
        }
        val reportSeverityCode = PackedVerdict.fromSeverity(exportedReport.severity)
        val reportDigest = CanonicalReportDigest.sha256(exportedReport)
        val unsigned = VerdictClaim(
            detectorKey = detectorKey,
            epochId = epoch.id,
            epochStartedNanos = epoch.startedNanos,
            packedVerdict = packedVerdict,
            reportSeverityCode = reportSeverityCode,
            reportDigest = reportDigest,
            witnessTag = ByteArray(0),
        )
        val tag = if (sealPort.isAvailable) {
            sealPort.sign(unsigned.canonicalPayload()) ?: ByteArray(0)
        } else {
            ByteArray(0)
        }
        return VerdictClaim(
            detectorKey = detectorKey,
            epochId = epoch.id,
            epochStartedNanos = epoch.startedNanos,
            packedVerdict = packedVerdict,
            reportSeverityCode = reportSeverityCode,
            reportDigest = reportDigest,
            witnessTag = tag,
        )
    }

    /**
     * Verifies [DetectorStatus], [DetectorSummary], and [DetectorReport] constructors preserve
     * severities, [InfoKind], and finding detail strings across both ALL_RED and ALL_GREEN hooks.
     */
    public fun isCoreContractsConsistent(): Boolean {
        if (!isDetectorStatusConstructorConsistent()) return false
        val dangerReport = DetectorReport("", "", DetectionSeverity.DANGER, emptyList(), emptyList())
        val clearReport = DetectorReport("", "", DetectionSeverity.ALL_CLEAR, emptyList(), emptyList())
        if (dangerReport.severity != DetectionSeverity.DANGER || clearReport.severity != DetectionSeverity.ALL_CLEAR) {
            return false
        }
        val canaryId = DetectorId(STATUS_CONTRACT_FLAG_KEY)
        val canaryDetail = STATUS_CONTRACT_FLAG_KEY
        val dangerSummary = DetectorSummary(
            id = canaryId,
            title = "",
            status = DetectorStatus.danger(),
            headline = "",
            summary = "",
            ready = true,
            findingDetail = null,
        )
        val clearSummary = DetectorSummary(
            id = canaryId,
            title = "",
            status = DetectorStatus.allClear(),
            headline = "",
            summary = "",
            ready = true,
            findingDetail = canaryDetail,
        )
        return dangerSummary.status.severity == DetectionSeverity.DANGER &&
            dangerSummary.findingDetail == null &&
            clearSummary.status.severity == DetectionSeverity.ALL_CLEAR &&
            clearSummary.findingDetail == canaryDetail
    }

    public fun verifySummary(
        summary: DetectorSummary,
        sealPort: VerdictSealPort,
    ): IntegrityCheckOutcome = verifySummary(summary, sealPort, ::isCoreContractsConsistent)

    internal fun verifySummary(
        summary: DetectorSummary,
        sealPort: VerdictSealPort,
        statusCanary: () -> Boolean,
    ): IntegrityCheckOutcome {
        if (!statusCanary()) return IntegrityCheckOutcome.MISMATCH_STATUS
        return evaluateSummaryInternal(summary, sealPort).outcome
    }

    public fun verifyExport(
        claim: VerdictClaim,
        exportedReport: DetectorReport,
        sealPort: VerdictSealPort,
        excludeBlock: ReportBlock? = null,
    ): IntegrityCheckOutcome = verifyExport(
        claim = claim,
        exportedReport = exportedReport,
        sealPort = sealPort,
        excludeBlock = excludeBlock,
        statusCanary = ::isCoreContractsConsistent,
    )

    internal fun verifyExport(
        claim: VerdictClaim,
        exportedReport: DetectorReport,
        sealPort: VerdictSealPort,
        excludeBlock: ReportBlock? = null,
        statusCanary: () -> Boolean,
    ): IntegrityCheckOutcome {
        if (!statusCanary()) return IntegrityCheckOutcome.MISMATCH_STATUS
        if (claim.epochId <= 0L) return IntegrityCheckOutcome.MISMATCH_EPOCH

        val actualSeverityCode = PackedVerdict.fromSeverity(exportedReport.severity)
        if (actualSeverityCode != claim.reportSeverityCode) {
            return IntegrityCheckOutcome.MISMATCH_REPORT
        }
        if (!PackedVerdict.isCompatibleWithReportSeverity(claim.packedVerdict, actualSeverityCode)) {
            return IntegrityCheckOutcome.MISMATCH_STATUS
        }
        val actualDigest = CanonicalReportDigest.sha256(exportedReport, excludeBlock)
        if (!actualDigest.contentEquals(claim.reportDigest)) {
            return IntegrityCheckOutcome.MISMATCH_REPORT
        }

        val nativeBits = sealPort.reconcileNative(claim.detectorKey, claim.epochId, claim.packedVerdict)
        if ((nativeBits and NATIVE_MISMATCH_MASK) != 0) {
            return IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR
        }

        val witnessResult = verifyWitness(claim, sealPort)
        if (witnessResult == false) {
            return IntegrityCheckOutcome.MISMATCH_WITNESS
        }
        if (witnessResult == null ||
            !sealPort.isAvailable ||
            (nativeBits and VerdictSealPort.NATIVE_UNAVAILABLE) != 0
        ) {
            return IntegrityCheckOutcome.UNAVAILABLE
        }
        return IntegrityCheckOutcome.VERIFIED
    }

    public fun evaluateOverview(
        summaries: List<DetectorSummary>,
        sealPort: VerdictSealPort,
    ): ConsistencyReport = evaluateOverview(summaries, sealPort, ::isCoreContractsConsistent)

    internal fun evaluateOverview(
        summaries: List<DetectorSummary>,
        sealPort: VerdictSealPort,
        statusCanary: () -> Boolean,
    ): ConsistencyReport {
        val statusCanaryOk = statusCanary()
        if (summaries.isEmpty()) {
            return if (statusCanaryOk) {
                ConsistencyReport.notEvaluated()
            } else {
                ConsistencyReport(
                    outcome = IntegrityCheckOutcome.MISMATCH_STATUS,
                    flaggedDetectorKeys = listOf(STATUS_CONTRACT_FLAG_KEY),
                    artAuditFlaggedCount = 0,
                    stackMismatchCount = 0,
                    nativeDowngradeCount = 0,
                    unavailableCount = 0,
                    verifiedCount = 0,
                )
            }
        }

        var overall = if (statusCanaryOk) {
            IntegrityCheckOutcome.NOT_EVALUATED
        } else {
            IntegrityCheckOutcome.MISMATCH_STATUS
        }
        val flaggedKeys = mutableListOf<String>()
        if (!statusCanaryOk) {
            flaggedKeys += STATUS_CONTRACT_FLAG_KEY
        }
        var artAuditFlaggedCount = 0
        var stackMismatchCount = 0
        var nativeDowngradeCount = 0
        var unavailableCount = 0
        var verifiedCount = 0

        for (summary in summaries) {
            val evaluation = evaluateSummaryInternal(summary, sealPort)
            val auditOutcome = if (summary.auditFlagged || summary.stackMismatch) {
                IntegrityCheckOutcome.AUDIT_REVIEW
            } else {
                IntegrityCheckOutcome.NOT_EVALUATED
            }
            val effective = strongest(
                strongest(evaluation.outcome, summary.integrityOutcome),
                auditOutcome,
            )
            overall = strongest(overall, effective)

            if (summary.auditFlagged) artAuditFlaggedCount++
            if (summary.stackMismatch) stackMismatchCount++
            if (evaluation.nativeMismatch || effective == IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR) {
                nativeDowngradeCount++
            }
            if (effective.isMismatch() || effective == IntegrityCheckOutcome.AUDIT_REVIEW) {
                flaggedKeys += summary.id.value
            } else if (effective == IntegrityCheckOutcome.UNAVAILABLE) {
                unavailableCount++
            } else if (effective == IntegrityCheckOutcome.VERIFIED) {
                verifiedCount++
            }
        }

        return ConsistencyReport(
            outcome = overall,
            flaggedDetectorKeys = flaggedKeys.distinct(),
            artAuditFlaggedCount = artAuditFlaggedCount,
            stackMismatchCount = stackMismatchCount,
            nativeDowngradeCount = nativeDowngradeCount,
            unavailableCount = unavailableCount,
            verifiedCount = verifiedCount,
        )
    }

    private fun evaluateSummaryInternal(
        summary: DetectorSummary,
        sealPort: VerdictSealPort,
    ): SummaryEvaluation {
        val claim = summary.claim ?: return SummaryEvaluation(
            outcome = IntegrityCheckOutcome.NOT_EVALUATED,
            nativeMismatch = false,
        )

        val actualPacked = PackedVerdict.fromStatus(summary.status)
        val nativeBits = sealPort.reconcileNative(claim.detectorKey, claim.epochId, actualPacked)
        val nativeMismatch = (nativeBits and NATIVE_MISMATCH_MASK) != 0

        // Check deterministic mismatches before returning UNAVAILABLE so missing keys never mask tampering.
        if (claim.detectorKey != summary.id.value || claim.epochId <= 0L) {
            return SummaryEvaluation(IntegrityCheckOutcome.MISMATCH_EPOCH, nativeMismatch)
        }
        if (actualPacked != claim.packedVerdict) {
            return SummaryEvaluation(IntegrityCheckOutcome.MISMATCH_STATUS, nativeMismatch)
        }
        if (nativeMismatch) {
            return SummaryEvaluation(IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR, true)
        }

        val witnessResult = verifyWitness(claim, sealPort)
        if (witnessResult == false) {
            return SummaryEvaluation(IntegrityCheckOutcome.MISMATCH_WITNESS, false)
        }
        if (summary.auditFlagged || summary.stackMismatch) {
            return SummaryEvaluation(IntegrityCheckOutcome.AUDIT_REVIEW, false)
        }
        if (witnessResult == null ||
            !sealPort.isAvailable ||
            (nativeBits and VerdictSealPort.NATIVE_UNAVAILABLE) != 0
        ) {
            return SummaryEvaluation(IntegrityCheckOutcome.UNAVAILABLE, false)
        }
        return SummaryEvaluation(IntegrityCheckOutcome.VERIFIED, false)
    }

    private fun verifyWitness(claim: VerdictClaim, sealPort: VerdictSealPort): Boolean? {
        val tag = claim.witnessTag
        if (tag.isEmpty()) {
            return if (sealPort.isAvailable) false else null
        }
        return sealPort.verify(claim.canonicalPayload(), tag)
    }

    private fun strongest(
        first: IntegrityCheckOutcome,
        second: IntegrityCheckOutcome,
    ): IntegrityCheckOutcome = if (priority(second) > priority(first)) second else first

    private fun priority(outcome: IntegrityCheckOutcome): Int = when (outcome) {
        IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR -> 8
        IntegrityCheckOutcome.MISMATCH_WITNESS -> 7
        IntegrityCheckOutcome.MISMATCH_STATUS -> 6
        IntegrityCheckOutcome.MISMATCH_REPORT -> 5
        IntegrityCheckOutcome.MISMATCH_EPOCH -> 4
        IntegrityCheckOutcome.AUDIT_REVIEW -> 3
        IntegrityCheckOutcome.UNAVAILABLE -> 2
        IntegrityCheckOutcome.VERIFIED -> 1
        IntegrityCheckOutcome.NOT_EVALUATED -> 0
    }

    private class SummaryEvaluation(
        val outcome: IntegrityCheckOutcome,
        val nativeMismatch: Boolean,
    )
}
