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

import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderEvidenceMode
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingSeverity
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderState
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey

/** Typed report values shared by the Bootloader copy mappers. */

internal fun stateValue(state: BootloaderState): UiText {
    val key = when (state) {
        BootloaderState.VERIFIED -> BootloaderCopyKey.STATE_VERIFIED
        BootloaderState.SELF_SIGNED -> BootloaderCopyKey.STATE_CUSTOM
        BootloaderState.UNLOCKED -> BootloaderCopyKey.STATE_UNLOCKED
        BootloaderState.FAILED_VERIFICATION -> BootloaderCopyKey.STATE_FAILED
        BootloaderState.LOCKED_UNKNOWN -> BootloaderCopyKey.STATE_LOCKED_UNKNOWN
        BootloaderState.UNKNOWN -> BootloaderCopyKey.STATE_UNKNOWN
    }
    return UiText.Message(key)
}

internal fun stateRowValue(
    state: BootloaderState,
    evidenceMode: BootloaderEvidenceMode,
): UiText {
    return when {
        state == BootloaderState.VERIFIED &&
            evidenceMode == BootloaderEvidenceMode.PROPERTIES_ONLY ->
            UiText.Message(BootloaderCopyKey.STATE_LOCKED_BY_PROPERTIES)

        state == BootloaderState.SELF_SIGNED ->
            UiText.Message(BootloaderCopyKey.VALUE_SELF_SIGNED)

        state == BootloaderState.LOCKED_UNKNOWN ->
            UiText.Message(BootloaderCopyKey.VALUE_LOCKED_STATE_UNKNOWN)

        else -> stateValue(state)
    }
}

internal fun proofValue(mode: BootloaderEvidenceMode): UiText {
    val key = when (mode) {
        BootloaderEvidenceMode.ATTESTATION -> BootloaderCopyKey.PROOF_ATTESTATION
        BootloaderEvidenceMode.PROPERTIES_ONLY -> BootloaderCopyKey.PROOF_PROPERTIES
        BootloaderEvidenceMode.UNAVAILABLE -> BootloaderCopyKey.PROOF_UNAVAILABLE
    }
    return UiText.Message(key)
}

internal fun tierValue(tier: TeeTier): UiText {
    val key = when (tier) {
        TeeTier.STRONGBOX -> BootloaderCopyKey.TIER_STRONGBOX
        TeeTier.TEE -> BootloaderCopyKey.TIER_TEE
        TeeTier.SOFTWARE -> BootloaderCopyKey.TIER_SOFTWARE
        TeeTier.NONE -> BootloaderCopyKey.TIER_NONE
        TeeTier.UNKNOWN -> BootloaderCopyKey.TIER_UNKNOWN
    }
    return UiText.Message(key)
}

internal fun trustValue(trustRoot: TeeTrustRoot): UiText {
    val key = when (trustRoot) {
        TeeTrustRoot.GOOGLE -> BootloaderCopyKey.TRUST_GOOGLE
        TeeTrustRoot.GOOGLE_RKP -> BootloaderCopyKey.TRUST_RKP
        TeeTrustRoot.AOSP -> BootloaderCopyKey.TRUST_AOSP
        TeeTrustRoot.FACTORY -> BootloaderCopyKey.TRUST_FACTORY
        TeeTrustRoot.UNKNOWN -> BootloaderCopyKey.TRUST_UNKNOWN
    }
    return UiText.Message(key)
}

internal fun trustRowValue(trustRoot: TeeTrustRoot): UiText {
    return if (trustRoot == TeeTrustRoot.GOOGLE_RKP) {
        UiText.Message(BootloaderCopyKey.VALUE_TRUST_GOOGLE_RKP)
    } else {
        trustValue(trustRoot)
    }
}

internal fun stateDetail(
    state: BootloaderState,
    evidenceMode: BootloaderEvidenceMode,
): UiText {
    if (state == BootloaderState.VERIFIED &&
        evidenceMode == BootloaderEvidenceMode.PROPERTIES_ONLY
    ) {
        return UiText.Message(BootloaderCopyKey.DETAIL_STATE_VERIFIED_PROPERTIES)
    }
    val key = when (state) {
        BootloaderState.VERIFIED -> BootloaderCopyKey.DETAIL_STATE_VERIFIED
        BootloaderState.SELF_SIGNED -> BootloaderCopyKey.DETAIL_STATE_SELF_SIGNED
        BootloaderState.UNLOCKED -> BootloaderCopyKey.DETAIL_STATE_UNLOCKED
        BootloaderState.FAILED_VERIFICATION -> BootloaderCopyKey.DETAIL_STATE_FAILED_VERIFICATION
        BootloaderState.LOCKED_UNKNOWN -> BootloaderCopyKey.DETAIL_STATE_LOCKED_UNKNOWN
        BootloaderState.UNKNOWN -> BootloaderCopyKey.DETAIL_STATE_UNKNOWN
    }
    return UiText.Message(key)
}

internal fun evidenceDetail(mode: BootloaderEvidenceMode): UiText {
    val key = when (mode) {
        BootloaderEvidenceMode.ATTESTATION -> BootloaderCopyKey.DETAIL_EVIDENCE_ATTESTATION
        BootloaderEvidenceMode.PROPERTIES_ONLY -> BootloaderCopyKey.DETAIL_EVIDENCE_PROPERTIES
        BootloaderEvidenceMode.UNAVAILABLE -> BootloaderCopyKey.DETAIL_EVIDENCE_UNAVAILABLE
    }
    return UiText.Message(key)
}

internal fun evidenceValue(mode: BootloaderEvidenceMode): UiText {
    val key = when (mode) {
        BootloaderEvidenceMode.ATTESTATION -> BootloaderCopyKey.VALUE_EVIDENCE_ATTESTATION
        BootloaderEvidenceMode.PROPERTIES_ONLY -> BootloaderCopyKey.VALUE_EVIDENCE_PROPERTIES
        BootloaderEvidenceMode.UNAVAILABLE -> BootloaderCopyKey.VALUE_UNAVAILABLE
    }
    return UiText.Message(key)
}

internal fun lockValue(deviceLocked: Boolean?): UiText {
    val key = when (deviceLocked) {
        true -> BootloaderCopyKey.VALUE_LOCKED
        false -> BootloaderCopyKey.STATE_UNLOCKED
        null -> BootloaderCopyKey.STATE_UNKNOWN
    }
    return UiText.Message(key)
}

internal fun severityStatus(severity: BootloaderFindingSeverity): DetectorStatus {
    return when (severity) {
        BootloaderFindingSeverity.SAFE -> DetectorStatus.allClear()
        BootloaderFindingSeverity.WARNING -> DetectorStatus.warning()
        BootloaderFindingSeverity.DANGER -> DetectorStatus.danger()
        BootloaderFindingSeverity.INFO -> DetectorStatus.info(InfoKind.SUPPORT)
    }
}
