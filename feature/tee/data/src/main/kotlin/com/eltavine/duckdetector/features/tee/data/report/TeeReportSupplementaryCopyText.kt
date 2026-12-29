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

import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceItemCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey

internal fun keyPairSigningIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy =
    evidenceCopy(TeeRowCopyKey.ROW_KEY_PAIR_SIGNING, rawBody(artifacts.pairConsistency.detail))

internal fun keyPairIndicatorCopy(): TeeEvidenceItemCopy =
    evidenceCopy(TeeRowCopyKey.ROW_KEY_PAIR, copyMessage(TeeIndicatorCopyKey.IND_KEY_PAIR_SIGNATURE_BODY))

internal fun aesGcmRoundTripIndicatorCopy(): TeeEvidenceItemCopy =
    evidenceCopy(TeeRowCopyKey.ROW_AES_GCM, copyMessage(TeeIndicatorCopyKey.IND_AES_GCM_ROUND_TRIP_BODY))

internal fun aesGcmUnauthorizedParamsIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy =
    evidenceCopy(
        TeeRowCopyKey.ROW_AES_GCM,
        copyMessage(
            TeeIndicatorCopyKey.IND_AES_GCM_UNAUTHORIZED_PARAMS_BODY,
            rawArg(aesGcmAuthorizationFailures(artifacts.aesGcm).joinToString("; ")),
        ),
    )

internal fun aesGcmSoftwareBackedIndicatorCopy(): TeeEvidenceItemCopy =
    evidenceCopy(
        TeeRowCopyKey.ROW_AES_GCM,
        copyMessage(TeeIndicatorCopyKey.IND_AES_GCM_SOFTWARE_BACKED_BODY),
    )

internal fun keyMintCryptoIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy =
    evidenceCopy(
        TeeRowCopyKey.ROW_KEYMINT_CRYPTO,
        copyMessage(
            TeeIndicatorCopyKey.IND_KEYMINT_CRYPTO_FAILED_BODY,
            rawArg(keyMintCryptoFailures(artifacts).joinToString("; ")),
        ),
    )

internal fun lifecycleIndicatorCopy(): TeeEvidenceItemCopy =
    evidenceCopy(
        TeeRowCopyKey.ROW_LIFECYCLE,
        copyMessage(TeeIndicatorCopyKey.IND_LIFECYCLE_CONTRADICTION_BODY),
    )

internal fun pureCertificateKeyObjectIndicatorCopy(): TeeEvidenceItemCopy =
    evidenceCopy(
        TeeRowCopyKey.ROW_PURE_CERTIFICATE,
        copyMessage(TeeIndicatorCopyKey.IND_PURE_CERT_KEY_OBJECT_BODY),
    )

internal fun pureCertificateSecurityLevelIndicatorCopy(): TeeEvidenceItemCopy =
    evidenceCopy(
        TeeRowCopyKey.ROW_PURE_CERTIFICATE,
        copyMessage(TeeIndicatorCopyKey.IND_PURE_CERT_SECURITY_LEVEL_BODY),
    )

internal fun operationPathIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy =
    evidenceCopy(
        TeeRowCopyKey.ROW_OPERATION_PATH,
        copyMessage(
            TeeIndicatorCopyKey.IND_OPERATION_PATH_FAILURE_BODY,
            nested(operationErrorPathStatusCopy(artifacts.operationErrorPath)),
        ),
    )

internal fun biometricTeeIndicatorCopy(): TeeEvidenceItemCopy =
    evidenceCopy(
        TeeRowCopyKey.ROW_BIOMETRIC_TEE,
        copyMessage(TeeIndicatorCopyKey.IND_BIOMETRIC_USER_AUTH_FAILED_BODY),
    )

// Binder probe detail strings are raw native/diagnostic output; their row titles are localized.
internal fun binderHookIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy =
    evidenceCopy(TeeRowCopyKey.ROW_BINDER_HOOK, rawBody(artifacts.binderHookBootstrap.detail))

internal fun binderChainIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy =
    evidenceCopy(TeeRowCopyKey.ROW_BINDER_CHAIN, rawBody(artifacts.binderChainConsistency.detail))

internal fun binderPatchModeIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy =
    evidenceCopy(TeeRowCopyKey.ROW_PATCH_MODE, rawBody(artifacts.binderPatchMode.detail))

internal fun legacyBinderHookIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy =
    evidenceCopy(TeeRowCopyKey.ROW_LEGACY_KEYSTORE_HOOK, rawBody(artifacts.legacyKeystorePath.detail))

internal fun updatePathIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy =
    evidenceCopy(TeeRowCopyKey.ROW_UPDATE_PATH, updateSubcomponentFailureSummaryCopy(artifacts))

internal fun tsLeafDerIndicatorCopy(): TeeEvidenceItemCopy =
    evidenceCopy(TeeRowCopyKey.ROW_TS_LEAF_DER, copyMessage(TeeIndicatorCopyKey.IND_TS_LEAF_DER_BODY))

internal fun trickyStoreIoctlIndicatorCopy(artifacts: TeeScanArtifacts): TeeEvidenceItemCopy {
    val parts = buildList<TeeText> {
        val native = artifacts.native
        if (native.gotHookDetected) add(copyMessage(TeeIndicatorCopyKey.IND_NATIVE_IOCTL_GOT_HOOK_BODY))
        if (native.inlineHookDetected) add(copyMessage(TeeIndicatorCopyKey.IND_NATIVE_IOCTL_INLINE_HOOK_BODY))
        if (native.honeypotDetected) add(copyMessage(TeeIndicatorCopyKey.IND_NATIVE_IOCTL_HONEYPOT_BODY))
    }
    return evidenceCopy(
        TeeRowCopyKey.ROW_TRICKYSTORE_IOCTL,
        joinWith(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, parts),
    )
}

internal fun trickyStoreMappingIndicatorCopy(): TeeEvidenceItemCopy =
    evidenceCopy(
        TeeRowCopyKey.ROW_TRICKYSTORE,
        copyMessage(TeeIndicatorCopyKey.IND_TRICKYSTORE_MAPPING_BODY),
    )

internal fun strongBoxHardFailureIndicatorCopy(message: String): TeeEvidenceItemCopy =
    evidenceCopy(TeeRowCopyKey.ROW_STRONGBOX, rawBody(message))
