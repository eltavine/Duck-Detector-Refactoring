/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.data.verification.keystore.Keystore2PostProcessingAnomalyKind
import com.eltavine.duckdetector.features.tee.data.verification.keystore.SupplementaryAttestationInfoAnomalyKind
import com.eltavine.duckdetector.features.tee.data.verification.keystore.VintfKeyMintVersionAnomalyKind
import com.eltavine.duckdetector.features.tee.data.verification.rkp.RkpProvisionedManufacturerAnomalyKind
import com.eltavine.duckdetector.features.tee.data.verification.rkp.RkpProvisionedManufacturerResult
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCheckValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSkipDetailCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey

private fun sentenceWithDetail(prefix: TeeText, detail: String): TeeText =
    joinWith(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, prefix, rawBody(detail))

internal fun vintfKeyMintVersionValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.vintfKeyMintVersion
    return when (result.anomalyKind) {
        VintfKeyMintVersionAnomalyKind.MISMATCH -> if (keyMintRuntimeIdentityMismatch(artifacts)) {
            sentenceWithDetail(
                copyMessage(TeeIndicatorCopyKey.IND_VINTF_SINGLE_RUNTIME_PREFIX),
                result.detail,
            )
        } else {
            sentenceWithDetail(
                copyMessage(TeeCheckValueCopyKey.CHK_VINTF_DECLARATION_MISMATCH),
                result.detail,
            )
        }
        VintfKeyMintVersionAnomalyKind.NONE -> sentenceWithDetail(
            copyMessage(TeeCheckValueCopyKey.CHK_VINTF_MATCHED),
            result.detail,
        )
        VintfKeyMintVersionAnomalyKind.UNREADABLE -> sentenceWithDetail(
            copyMessage(TeeCheckValueCopyKey.CHK_VINTF_UNREADABLE),
            result.detail,
        )
        VintfKeyMintVersionAnomalyKind.NO_DECLARATION -> sentenceWithDetail(
            copyMessage(TeeCheckValueCopyKey.CHK_VINTF_NO_DECLARATION),
            result.detail,
        )
        VintfKeyMintVersionAnomalyKind.NO_ATTESTED_VERSION -> sentenceWithDetail(
            copyMessage(TeeCheckValueCopyKey.CHK_VINTF_NO_ATTESTED),
            result.detail,
        )
    }
}

internal fun postProcessingValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.postProcessing
    val prefix = copyMessage(
        when (result.anomalyKind) {
            Keystore2PostProcessingAnomalyKind.ROOT_OF_TRUST_DIVERGENCE ->
                TeeCheckValueCopyKey.CHK_POST_ROOT_OF_TRUST
            Keystore2PostProcessingAnomalyKind.TIMING_DETECTED ->
                TeeCheckValueCopyKey.CHK_POST_TIMING_DETECTED
            Keystore2PostProcessingAnomalyKind.TIMING_SUSPECT ->
                TeeCheckValueCopyKey.CHK_POST_TIMING_SUSPECT
            Keystore2PostProcessingAnomalyKind.NONE -> TeeCheckValueCopyKey.CHK_POST_NONE
            Keystore2PostProcessingAnomalyKind.RKP_UNAVAILABLE ->
                TeeCheckValueCopyKey.CHK_POST_RKP_UNAVAILABLE
            Keystore2PostProcessingAnomalyKind.RKP_FALLBACK_INCONCLUSIVE ->
                TeeCheckValueCopyKey.CHK_POST_RKP_FALLBACK
            Keystore2PostProcessingAnomalyKind.UNMEASURABLE ->
                TeeCheckValueCopyKey.CHK_POST_UNMEASURABLE
        },
    )
    val detail = when (artifacts.postProcessingSkipReason) {
        TeePostProcessingSkipReason.PLATFORM_BELOW_ANDROID_15 ->
            copyMessage(TeeSkipDetailCopyKey.SKIP_POST_PROCESSING_PLATFORM)
        TeePostProcessingSkipReason.HARDWARE_KEYMINT_TIER_UNAVAILABLE ->
            copyMessage(TeeSkipDetailCopyKey.SKIP_POST_PROCESSING_NO_KEYMINT)
        null -> rawBody(result.detail)
    }
    return joinWith(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, prefix, detail)
}

internal fun supplementaryAttestationInfoValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.supplementaryAttestationInfo
    return when (result.anomalyKind) {
        SupplementaryAttestationInfoAnomalyKind.MISSING_ATTESTATION_MODULE_HASH ->
            sentenceWithDetail(
                copyMessage(TeeCheckValueCopyKey.CHK_MODULE_HASH_OMITTED),
                result.detail,
            )
        SupplementaryAttestationInfoAnomalyKind.MISMATCH -> sentenceWithDetail(
            copyMessage(TeeCheckValueCopyKey.CHK_MODULE_HASH_MISMATCH),
            result.detail,
        )
        SupplementaryAttestationInfoAnomalyKind.UNEXPECTED_ATTESTATION_MODULE_HASH ->
            sentenceWithDetail(
                copyMessage(TeeCheckValueCopyKey.CHK_MODULE_HASH_PRESENT_UNAVAILABLE),
                result.detail,
            )
        SupplementaryAttestationInfoAnomalyKind.NONE -> if (result.attestedModuleHashHex == null) {
            sentenceWithDetail(
                copyMessage(TeeCheckValueCopyKey.CHK_MODULE_HASH_NOT_REQUIRED),
                result.detail,
            )
        } else {
            sentenceWithDetail(
                copyMessage(TeeCheckValueCopyKey.CHK_MODULE_HASH_MATCHED),
                result.detail,
            )
        }
        SupplementaryAttestationInfoAnomalyKind.UNSUPPORTED -> copyMessage(
            TeeCheckValueCopyKey.CHK_UNAVAILABLE_WITH_DETAIL,
            rawArg(result.detail),
        )
    }
}

internal fun pureCertificateValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.pureCertificate
    return when {
        !result.executed -> notRunCopy(result.probeError)
        result.pureCertificateReturnsNullKey -> copyMessage(TeeCheckValueCopyKey.CHK_PURE_CERT_NULL_KEY)
        else -> copyMessage(TeeCheckValueCopyKey.CHK_PURE_CERT_RETURNED_KEY)
    }
}

internal fun pureCertificateTopLevelSecurityValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.pureCertificateSecurityLevel
    return copyMessage(
        when {
            !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
            result.securityLevelPresent -> TeeCheckValueCopyKey.CHK_SECURITY_LEVEL_EXPOSED
            else -> TeeCheckValueCopyKey.CHK_NO_SECURITY_LEVEL_EXPOSED
        },
    )
}

internal fun pureCertificateMetadataSecurityValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.pureCertificateSecurityLevel
    return copyMessage(
        when {
            !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
            result.metadataSecurityLevelPresent -> TeeCheckValueCopyKey.CHK_METADATA_SECURITY_LEVEL_EXPOSED
            else -> TeeCheckValueCopyKey.CHK_NO_METADATA_SECURITY_LEVEL_EXPOSED
        },
    )
}

internal fun rkpManufacturerDetailCopy(result: RkpProvisionedManufacturerResult): TeeText {
    val parts = buildList {
        if (result.comparisons.isEmpty()) {
            add(copyMessage(TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_NO_PAIR_BODY))
        }
        result.comparisons.forEach { comparison ->
            add(
                copyMessage(
                    if (comparison.matches) {
                        TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MATCHED_BODY
                    } else {
                        TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MISMATCHED_BODY
                    },
                    rawArg(comparison.leftSource),
                    rawArg(comparison.leftValue),
                    rawArg(comparison.rightSource),
                    rawArg(comparison.rightValue),
                ),
            )
        }
        if (result.unavailableSources.isNotEmpty()) {
            add(
                copyMessage(
                    TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_NOT_EVALUATED_BODY,
                    rawArg(result.unavailableSources.joinToString()),
                ),
            )
        }
        if (result.anomalyKind == RkpProvisionedManufacturerAnomalyKind.MISMATCH) {
            add(copyMessage(TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MISMATCH_NOTE_BODY))
        }
    }
    return joinWith(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, parts)
}
