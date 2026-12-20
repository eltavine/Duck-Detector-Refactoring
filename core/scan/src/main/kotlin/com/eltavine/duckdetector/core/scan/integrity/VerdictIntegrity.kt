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
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.report.ReportBlock
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/**
 * Primitive verdict codes decoupled from [DetectorStatus] and [DetectionSeverity] so integrity
 * verification does not depend on status constructors or enum identities.
 */
public object PackedVerdict {
    public const val UNSPECIFIED: Int = 0
    public const val INFO_SUPPORT: Int = 1
    public const val INFO_ERROR: Int = 2
    public const val ALL_CLEAR: Int = 3
    public const val WARNING: Int = 4
    public const val DANGER: Int = 5

    public fun fromStatus(status: DetectorStatus): Int =
        fromSeverity(status.severity, status.infoKind)

    public fun fromSeverity(severity: DetectionSeverity, infoKind: InfoKind? = null): Int =
        when (severity) {
            DetectionSeverity.INFO -> if (infoKind == InfoKind.ERROR) INFO_ERROR else INFO_SUPPORT
            DetectionSeverity.ALL_CLEAR -> ALL_CLEAR
            DetectionSeverity.WARNING -> WARNING
            DetectionSeverity.DANGER -> DANGER
        }

    internal fun isCompatibleWithReportSeverity(packedVerdict: Int, reportSeverityCode: Int): Boolean =
        when (packedVerdict) {
            INFO_SUPPORT, INFO_ERROR -> reportSeverityCode == INFO_SUPPORT
            ALL_CLEAR -> reportSeverityCode == ALL_CLEAR
            WARNING -> reportSeverityCode == WARNING
            DANGER -> reportSeverityCode == DANGER
            else -> false
        }
}

/**
 * Immutable primitive-encoded claim binding a detector scan epoch, verdict code, canonical
 * report digest, and optional witness tag. Intentionally not a `data class` and carries no
 * [DetectorStatus] reference.
 */
public class VerdictClaim(
    public val detectorKey: String,
    public val epochId: Long,
    public val epochStartedNanos: Long,
    public val packedVerdict: Int,
    public val reportSeverityCode: Int,
    reportDigest: ByteArray,
    witnessTag: ByteArray,
) {
    private val storedReportDigest: ByteArray = reportDigest.copyOf()
    private val storedWitnessTag: ByteArray = witnessTag.copyOf()

    public val reportDigest: ByteArray
        get() = storedReportDigest.copyOf()

    public val witnessTag: ByteArray
        get() = storedWitnessTag.copyOf()

    /** Deterministic length-prefixed big-endian binary payload covered by [witnessTag]. */
    public fun canonicalPayload(): ByteArray {
        val buffer = ByteArrayOutputStream()
        DataOutputStream(buffer).use { out ->
            out.writeByte(PAYLOAD_VERSION)
            val keyBytes = detectorKey.toByteArray(Charsets.UTF_8)
            out.writeInt(keyBytes.size)
            out.write(keyBytes)
            out.writeLong(epochId)
            out.writeLong(epochStartedNanos)
            out.writeInt(packedVerdict)
            out.writeInt(reportSeverityCode)
            out.writeInt(storedReportDigest.size)
            out.write(storedReportDigest)
        }
        return buffer.toByteArray()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VerdictClaim) return false
        return detectorKey == other.detectorKey &&
            epochId == other.epochId &&
            epochStartedNanos == other.epochStartedNanos &&
            packedVerdict == other.packedVerdict &&
            reportSeverityCode == other.reportSeverityCode &&
            storedReportDigest.contentEquals(other.storedReportDigest) &&
            storedWitnessTag.contentEquals(other.storedWitnessTag)
    }

    override fun hashCode(): Int {
        var result = detectorKey.hashCode()
        result = 31 * result + epochId.hashCode()
        result = 31 * result + epochStartedNanos.hashCode()
        result = 31 * result + packedVerdict
        result = 31 * result + reportSeverityCode
        result = 31 * result + storedReportDigest.contentHashCode()
        result = 31 * result + storedWitnessTag.contentHashCode()
        return result
    }

    override fun toString(): String =
        "VerdictClaim(detectorKey=$detectorKey, epochId=$epochId, packedVerdict=$packedVerdict, " +
            "reportSeverityCode=$reportSeverityCode, digestBytes=${storedReportDigest.size}, " +
            "witnessBytes=${storedWitnessTag.size})"

    private companion object {
        const val PAYLOAD_VERSION: Int = 1
    }
}

public enum class IntegrityCheckOutcome {
    VERIFIED,
    MISMATCH_STATUS,
    MISMATCH_REPORT,
    MISMATCH_EPOCH,
    MISMATCH_WITNESS,
    MISMATCH_NATIVE_FLOOR,
    AUDIT_REVIEW,
    UNAVAILABLE,
    NOT_EVALUATED,
}

public fun IntegrityCheckOutcome.isMismatch(): Boolean = when (this) {
    IntegrityCheckOutcome.MISMATCH_STATUS,
    IntegrityCheckOutcome.MISMATCH_REPORT,
    IntegrityCheckOutcome.MISMATCH_EPOCH,
    IntegrityCheckOutcome.MISMATCH_WITNESS,
    IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR -> true
    IntegrityCheckOutcome.AUDIT_REVIEW,
    IntegrityCheckOutcome.VERIFIED,
    IntegrityCheckOutcome.UNAVAILABLE,
    IntegrityCheckOutcome.NOT_EVALUATED -> false
}

/**
 * Dependency-inverted witness and native floor port. Implementations live outside `:core:scan`
 * (e.g., backed by native code in `:core:native` and injected by `:app`).
 */
public interface VerdictSealPort {
    public val isAvailable: Boolean

    public fun beginEpoch(epochId: Long) {}

    public fun sign(payload: ByteArray): ByteArray?

    public fun verify(payload: ByteArray, tag: ByteArray): Boolean?

    /** Returns bitmask: `0` ok, `1` downgraded, `2` self-text tampered, `4` unavailable. */
    public fun reconcileNative(detectorKey: String, epochId: Long, claimedPackedVerdict: Int): Int

    public companion object {
        public const val NATIVE_OK: Int = 0
        public const val NATIVE_DOWNGRADED: Int = 1
        public const val NATIVE_SELF_TEXT_TAMPERED: Int = 2
        public const val NATIVE_UNAVAILABLE: Int = 4

        public val Unavailable: VerdictSealPort = object : VerdictSealPort {
            override val isAvailable: Boolean = false
            override fun sign(payload: ByteArray): ByteArray? = null
            override fun verify(payload: ByteArray, tag: ByteArray): Boolean? = null
            override fun reconcileNative(
                detectorKey: String,
                epochId: Long,
                claimedPackedVerdict: Int,
            ): Int = NATIVE_UNAVAILABLE
        }
    }
}

/** Structured result produced by an app-injected card integrity audit. */
public class CardAuditOutcome(
    public val reportBlock: ReportBlock.Rows,
    public val artFlags: Int,
    public val hasArtObservation: Boolean,
    public val hasStackMismatch: Boolean,
    public val hasStackInconclusive: Boolean,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CardAuditOutcome) return false
        return reportBlock == other.reportBlock &&
            artFlags == other.artFlags &&
            hasArtObservation == other.hasArtObservation &&
            hasStackMismatch == other.hasStackMismatch &&
            hasStackInconclusive == other.hasStackInconclusive
    }

    override fun hashCode(): Int {
        var result = reportBlock.hashCode()
        result = 31 * result + artFlags
        result = 31 * result + hasArtObservation.hashCode()
        result = 31 * result + hasStackMismatch.hashCode()
        result = 31 * result + hasStackInconclusive.hashCode()
        return result
    }

    override fun toString(): String =
        "CardAuditOutcome(artFlags=$artFlags, hasArtObservation=$hasArtObservation, " +
            "hasStackMismatch=$hasStackMismatch, hasStackInconclusive=$hasStackInconclusive, " +
            "reportBlock=$reportBlock)"
}

/**
 * Dashboard-level integrity evaluation result kept distinct from `DetectorStatus` so status
 * constructor interception cannot suppress inconsistency evidence.
 */
public class ConsistencyReport(
    public val outcome: IntegrityCheckOutcome,
    flaggedDetectorKeys: List<String>,
    public val artAuditFlaggedCount: Int,
    public val stackMismatchCount: Int,
    public val nativeDowngradeCount: Int,
    public val unavailableCount: Int,
    public val verifiedCount: Int,
) {
    public val flaggedDetectorKeys: List<String> = flaggedDetectorKeys.toList()

    public val hasTamperEvidence: Boolean
        get() = outcome.isMismatch() || outcome == IntegrityCheckOutcome.AUDIT_REVIEW

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ConsistencyReport) return false
        return outcome == other.outcome &&
            flaggedDetectorKeys == other.flaggedDetectorKeys &&
            artAuditFlaggedCount == other.artAuditFlaggedCount &&
            stackMismatchCount == other.stackMismatchCount &&
            nativeDowngradeCount == other.nativeDowngradeCount &&
            unavailableCount == other.unavailableCount &&
            verifiedCount == other.verifiedCount
    }

    override fun hashCode(): Int {
        var result = outcome.hashCode()
        result = 31 * result + flaggedDetectorKeys.hashCode()
        result = 31 * result + artAuditFlaggedCount
        result = 31 * result + stackMismatchCount
        result = 31 * result + nativeDowngradeCount
        result = 31 * result + unavailableCount
        result = 31 * result + verifiedCount
        return result
    }

    override fun toString(): String =
        "ConsistencyReport(outcome=$outcome, flaggedDetectorKeys=$flaggedDetectorKeys, " +
            "artAuditFlaggedCount=$artAuditFlaggedCount, stackMismatchCount=$stackMismatchCount, " +
            "nativeDowngradeCount=$nativeDowngradeCount, unavailableCount=$unavailableCount, " +
            "verifiedCount=$verifiedCount)"

    public companion object {
        public fun notEvaluated(): ConsistencyReport = ConsistencyReport(
            outcome = IntegrityCheckOutcome.NOT_EVALUATED,
            flaggedDetectorKeys = emptyList(),
            artAuditFlaggedCount = 0,
            stackMismatchCount = 0,
            nativeDowngradeCount = 0,
            unavailableCount = 0,
            verifiedCount = 0,
        )
    }
}
