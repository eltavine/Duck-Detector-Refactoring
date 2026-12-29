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

package com.eltavine.duckdetector.features.bootloader.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFinding
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingGroup
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingSeverity
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderImpactKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderReport
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderStage
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderDetailRowCopy
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderImpactCopy

/** Maps typed Bootloader findings, impacts, and section rows to localized copy descriptors. */

internal fun buildRows(
    report: BootloaderReport,
    group: BootloaderFindingGroup,
    placeholders: List<UiText>,
): List<BootloaderDetailRowCopy> {
    val rows = when (group) {
        BootloaderFindingGroup.STATE -> report.stateRows
        BootloaderFindingGroup.ATTESTATION -> report.attestationRows
        BootloaderFindingGroup.PROPERTIES -> report.propertyRows
        BootloaderFindingGroup.CONSISTENCY -> report.consistencyRows
    }
    return when (report.stage) {
        BootloaderStage.LOADING -> placeholderRows(
            placeholders,
            UiText.Message(BootloaderCopyKey.VALUE_PENDING),
            DetectorStatus.info(InfoKind.SUPPORT),
        )

        BootloaderStage.FAILED -> placeholderRows(
            placeholders,
            UiText.Message(BootloaderCopyKey.VALUE_ERROR),
            DetectorStatus.info(InfoKind.ERROR),
        )

        BootloaderStage.READY -> if (rows.isEmpty()) {
            listOf(
                BootloaderDetailRowCopy(
                    label = UiText.Message(BootloaderCopyKey.ROW_STATUS),
                    value = UiText.Message(BootloaderCopyKey.VALUE_NONE),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                    detail = UiText.Message(BootloaderCopyKey.DETAIL_NO_ROWS),
                ),
            )
        } else {
            rows.map { findingRow(report, it) }
        }
    }
}

internal fun placeholderRows(
    labels: List<UiText>,
    value: UiText,
    status: DetectorStatus,
): List<BootloaderDetailRowCopy> {
    return labels.map { label ->
        BootloaderDetailRowCopy(label = label, value = value, status = status)
    }
}

internal fun findingRow(
    report: BootloaderReport,
    finding: BootloaderFinding,
): BootloaderDetailRowCopy {
    return BootloaderDetailRowCopy(
        label = findingLabel(finding),
        value = findingValue(report, finding),
        status = severityStatus(finding.severity),
        detail = findingDetail(report, finding),
        detailMonospace = finding.detailMonospace,
    )
}

internal fun findingLabel(finding: BootloaderFinding): UiText {
    finding.labelSpec?.let { return renderBootloaderCopy(it) }
    val key = when (finding.kind) {
        BootloaderFindingKind.BOOT_STATE -> BootloaderCopyKey.ROW_BOOT_STATE
        BootloaderFindingKind.EVIDENCE_MODE -> BootloaderCopyKey.ROW_EVIDENCE_SOURCE
        BootloaderFindingKind.LOCK_STATE -> BootloaderCopyKey.ROW_LOCK_STATE
        BootloaderFindingKind.TRUST_ROOT -> BootloaderCopyKey.ROW_TRUST_ROOT
        BootloaderFindingKind.ATTESTATION_UNAVAILABLE -> BootloaderCopyKey.ROW_KEY_ATTESTATION
        BootloaderFindingKind.ATTESTATION_TIER -> BootloaderCopyKey.ROW_ATTESTATION_TIER
        BootloaderFindingKind.ATTESTATION_CHAIN -> BootloaderCopyKey.ROW_CERTIFICATE_CHAIN
        BootloaderFindingKind.ATTESTED_BOOT_STATE -> BootloaderCopyKey.ROW_ATTESTED_BOOT_STATE
        BootloaderFindingKind.ATTESTED_LOCK -> BootloaderCopyKey.ROW_ATTESTED_DEVICE_LOCKED
        BootloaderFindingKind.ATTESTED_BOOT_HASH,
        BootloaderFindingKind.BOOT_HASH_ALL_ZERO,
        -> BootloaderCopyKey.ROW_ATTESTED_BOOT_HASH

        BootloaderFindingKind.ATTESTED_BOOT_KEY,
        BootloaderFindingKind.BOOT_KEY_ALL_ZERO,
        -> BootloaderCopyKey.ROW_ATTESTED_BOOT_KEY

        BootloaderFindingKind.VBMETA_DIGEST_MISMATCH,
        BootloaderFindingKind.VBMETA_DIGEST_MISSING,
        BootloaderFindingKind.BOOT_CONSISTENCY_CLEAN,
        -> BootloaderCopyKey.ROW_ATTESTED_HASH_VS_VBMETA_DIGEST

        BootloaderFindingKind.WIDEVINE_CREDENTIAL -> BootloaderCopyKey.ROW_WIDEVINE_CREDENTIAL
        BootloaderFindingKind.WIDEVINE_PROPERTY_PARITY -> BootloaderCopyKey.ROW_WIDEVINE_PARITY
        null -> return UiText.Literal(finding.label)
    }
    return UiText.Message(key)
}

internal fun findingValue(
    report: BootloaderReport,
    finding: BootloaderFinding,
): UiText {
    finding.valueSpec?.let { return renderBootloaderCopy(it) }
    return when (finding.kind) {
        BootloaderFindingKind.BOOT_STATE -> stateRowValue(report.state, report.evidenceMode)
        BootloaderFindingKind.EVIDENCE_MODE -> evidenceValue(report.evidenceMode)
        BootloaderFindingKind.LOCK_STATE -> lockValue(report.deviceLocked)
        BootloaderFindingKind.TRUST_ROOT -> trustRowValue(report.trustRoot)
        BootloaderFindingKind.ATTESTATION_TIER -> tierValue(report.tier)
        BootloaderFindingKind.ATTESTATION_UNAVAILABLE -> if (report.keyPairGenerationFailure) {
            UiText.Message(BootloaderCopyKey.VALUE_FAILED)
        } else {
            UiText.Message(BootloaderCopyKey.VALUE_UNAVAILABLE)
        }

        BootloaderFindingKind.ATTESTATION_CHAIN -> if (report.certificateChainValid) {
            UiText.Message(BootloaderCopyKey.VALUE_VALID)
        } else {
            UiText.Message(BootloaderCopyKey.VALUE_BROKEN)
        }

        BootloaderFindingKind.BOOT_CONSISTENCY_CLEAN -> if (
            finding.severity == BootloaderFindingSeverity.SAFE
        ) {
            UiText.Message(BootloaderCopyKey.VALUE_ALIGNED)
        } else {
            UiText.Message(BootloaderCopyKey.VALUE_NOT_COMPARED)
        }

        BootloaderFindingKind.VBMETA_DIGEST_MISMATCH ->
            UiText.Message(BootloaderCopyKey.VALUE_MISMATCH)

        BootloaderFindingKind.VBMETA_DIGEST_MISSING ->
            UiText.Message(BootloaderCopyKey.VALUE_DIGEST_MISSING)

        BootloaderFindingKind.BOOT_HASH_ALL_ZERO,
        BootloaderFindingKind.BOOT_KEY_ALL_ZERO,
        -> UiText.Message(BootloaderCopyKey.VALUE_ALL_ZEROS)

        else -> UiText.Literal(badgeValue(finding.value))
    }
}

internal fun findingDetail(
    report: BootloaderReport,
    finding: BootloaderFinding,
): UiText? {
    val detail = finding.detail ?: return null
    finding.detailSpec?.let { return renderBootloaderCopy(it) }
    return when (finding.kind) {
        BootloaderFindingKind.BOOT_STATE -> stateDetail(report.state, report.evidenceMode)
        BootloaderFindingKind.EVIDENCE_MODE -> evidenceDetail(report.evidenceMode)
        BootloaderFindingKind.ATTESTATION_UNAVAILABLE -> if (report.errorMessage == null) {
            UiText.Message(BootloaderCopyKey.DETAIL_ATTESTATION_UNAVAILABLE)
        } else {
            UiText.Literal(detail)
        }

        BootloaderFindingKind.ATTESTED_BOOT_STATE ->
            UiText.Message(BootloaderCopyKey.DETAIL_ATTESTED_BOOT_STATE)

        BootloaderFindingKind.ATTESTED_LOCK ->
            UiText.Message(BootloaderCopyKey.DETAIL_ATTESTED_DEVICE_LOCKED)

        else -> UiText.Literal(detail)
    }
}

internal fun buildImpactItems(report: BootloaderReport): List<BootloaderImpactCopy> {
    return when (report.stage) {
        BootloaderStage.LOADING -> listOf(
            BootloaderImpactCopy(
                text = UiText.Message(BootloaderCopyKey.IMPACT_LOADING),
                status = DetectorStatus.info(InfoKind.SUPPORT),
            ),
        )

        BootloaderStage.FAILED -> listOf(
            BootloaderImpactCopy(
                text = report.errorMessage?.let(UiText::Literal)
                    ?: UiText.Message(BootloaderCopyKey.IMPACT_FAILED_FALLBACK),
                status = DetectorStatus.info(InfoKind.ERROR),
            ),
        )

        BootloaderStage.READY -> report.impacts.map { impact ->
            BootloaderImpactCopy(
                text = impact.kind?.let(::impactValue) ?: UiText.Literal(impact.text),
                status = severityStatus(impact.severity),
            )
        }
    }
}

internal fun impactValue(kind: BootloaderImpactKind): UiText {
    val key = when (kind) {
        BootloaderImpactKind.UNLOCKED -> BootloaderCopyKey.IMPACT_UNLOCKED
        BootloaderImpactKind.FAILED_VERIFICATION -> BootloaderCopyKey.IMPACT_FAILED_VERIFICATION
        BootloaderImpactKind.SELF_SIGNED -> BootloaderCopyKey.IMPACT_SELF_SIGNED
        BootloaderImpactKind.ATTESTATION_CONTRADICTION ->
            BootloaderCopyKey.IMPACT_ATTESTATION_CONTRADICTION

        BootloaderImpactKind.SAMSUNG_FUSE_TRIPPED -> BootloaderCopyKey.IMPACT_SAMSUNG_FUSE_TRIPPED
        BootloaderImpactKind.DEBUG_BUILD -> BootloaderCopyKey.IMPACT_DEBUG_BUILD
        BootloaderImpactKind.PROPERTIES_ONLY -> BootloaderCopyKey.IMPACT_PROPERTIES_ONLY
        BootloaderImpactKind.WIDEVINE_CREDENTIAL -> BootloaderCopyKey.IMPACT_WIDEVINE_CREDENTIAL
        BootloaderImpactKind.WIDEVINE_PARITY -> BootloaderCopyKey.IMPACT_WIDEVINE_PARITY
        BootloaderImpactKind.NO_ADVERSE_SIGNAL -> BootloaderCopyKey.IMPACT_NO_ADVERSE_SIGNAL
        BootloaderImpactKind.CROSS_LAYER_CAUTION -> BootloaderCopyKey.IMPACT_CROSS_LAYER_CAUTION
    }
    return UiText.Message(key)
}

internal fun statePlaceholderLabels(): List<UiText> = listOf(
    BootloaderCopyKey.ROW_BOOT_STATE,
    BootloaderCopyKey.ROW_EVIDENCE_SOURCE,
    BootloaderCopyKey.ROW_LOCK_STATE,
    BootloaderCopyKey.ROW_TRUST_ROOT,
).map(UiText::Message)

internal fun attestationPlaceholderLabels(): List<UiText> = listOf(
    BootloaderCopyKey.ROW_ATTESTATION_TIER,
    BootloaderCopyKey.ROW_CERTIFICATE_CHAIN,
    BootloaderCopyKey.ROW_ATTESTED_BOOT_STATE,
    BootloaderCopyKey.ROW_ATTESTED_DEVICE_LOCKED,
).map(UiText::Message)

internal fun propertyPlaceholderLabels(): List<UiText> = listOf(
    "ro.boot.flash.locked",
    "ro.boot.verifiedbootstate",
    "ro.boot.vbmeta.device_state",
    "partition.system.verified",
).map(UiText::Literal)

internal fun consistencyPlaceholderLabels(): List<UiText> = listOf(
    BootloaderCopyKey.ROW_ATTESTED_HASH_VS_VBMETA_DIGEST,
    BootloaderCopyKey.ROW_VERIFIED_BOOT_COHERENCE,
    BootloaderCopyKey.ROW_PROPERTY_SOURCE_MISMATCH,
    BootloaderCopyKey.ROW_WIDEVINE_CREDENTIAL,
    BootloaderCopyKey.ROW_WIDEVINE_PARITY,
).map(UiText::Message)

internal fun badgeValue(value: String): String {
    return if (value.length > 18) value.take(17) + "…" else value
}
