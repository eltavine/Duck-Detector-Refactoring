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

import com.eltavine.duckdetector.features.tee.data.verification.keystore.CertificateComparison
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCheckValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSkipDetailCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText

internal fun binderChainConsistencyValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.binderChainConsistency
    val status: TeeText = when {
        result.hookInstallFailed -> copyMessage(TeeCheckValueCopyKey.CHK_HOOK_INSTALLATION_FAILED)
        !result.executed -> copyMessage(TeeCheckValueCopyKey.CHK_SKIPPED)
        !result.hookInstalled -> copyMessage(TeeCheckValueCopyKey.CHK_HOOK_BOOTSTRAP_FAILED)
        result.suspiciousLeafIssuerSpki -> copyMessage(TeeCheckValueCopyKey.CHK_LEAF_SPKI_MATCHED_ISSUER)
        result.repeatedLifecycleContradiction ->
            copyMessage(TeeCheckValueCopyKey.CHK_GENERATION_ALIAS_ABSENT)
        result.aliasMissingBeforeDelete ->
            copyMessage(TeeCheckValueCopyKey.CHK_ALIAS_MISSING_BEFORE_DELETE)
        result.deleteVerificationUnavailable ->
            copyMessage(TeeCheckValueCopyKey.CHK_DELETE_VERIFY_UNAVAILABLE)
        !result.deleteEntryRemovedAlias -> copyMessage(TeeCheckValueCopyKey.CHK_DELETE_LEFT_ALIAS)
        result.generateComparison == CertificateComparison.MISMATCH ->
            copyMessage(TeeCheckValueCopyKey.CHK_GENERATE_CERT_DIFFERED)
        result.javaComparison == CertificateComparison.MISMATCH ->
            copyMessage(TeeCheckValueCopyKey.CHK_JAVA_BINDER_DIVERGED)
        result.nativeTestFailureReasons.isNotEmpty() ->
            rawBody(result.nativeTestFailureReasons.joinToString("; "))
        result.activeProbeRepeated && !result.activeProbeSecondCycleSucceeded ->
            copyMessage(TeeCheckValueCopyKey.CHK_REPEATED_ACTIVE_PROBE_FAILED)
        !result.coverageComplete -> copyMessage(TeeCheckValueCopyKey.CHK_PARTIAL_COVERAGE)
        else -> copyMessage(TeeCheckValueCopyKey.CHK_JAVA_BINDER_ALIGNED)
    }
    val detail = skipDetailCopy(
        artifacts,
        result.detail,
        TeeSkipDetailCopyKey.SKIP_BINDER_CHAIN,
    )
    return if (artifacts.deepChecksSkipped || result.detail.isNotBlank()) joinCopy(status, detail) else status
}

internal fun binderHookBootstrapValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.binderHookBootstrap
    return copyMessage(
        when {
            !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
            result.hookInstalled -> TeeCheckValueCopyKey.CHK_HOOK_INSTALLED
            else -> TeeCheckValueCopyKey.CHK_HOOK_BOOTSTRAP_FAILED_4545
        },
    )
}

internal fun legacyKeystorePathValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.legacyKeystorePath
    return copyMessage(
        when {
            result.privateBinderChainMismatch ->
                TeeCheckValueCopyKey.CHK_PRIVATE_BINDER_CHAIN_DIVERGED
            result.hookLeafMissing -> TeeCheckValueCopyKey.CHK_NO_USRCERT_LEAF
            result.executionFailed -> TeeCheckValueCopyKey.CHK_LEGACY_LIFECYCLE_FAILED
            result.hookInstallFailed -> TeeCheckValueCopyKey.CHK_HOOK_INSTALLATION_FAILED
            !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
            !result.hookInstalled -> TeeCheckValueCopyKey.CHK_HOOK_UNAVAILABLE
            result.suspiciousLeafIssuerSpki -> TeeCheckValueCopyKey.CHK_LEAF_SPKI_MATCHED_ISSUER
            result.certificateChainTooShort -> TeeCheckValueCopyKey.CHK_NATIVETEST_ISSUER_MISSING
            !result.legacyMaterialAvailable && !result.privateBinderAvailable ->
                TeeCheckValueCopyKey.CHK_KEYSTORE1_MATERIAL_MISSING
            result.chainMatches -> TeeCheckValueCopyKey.CHK_LEGACY_PATH_ALIGNED
            result.userCertCaptured || result.caCertCaptured ->
                TeeCheckValueCopyKey.CHK_LEGACY_PATH_DIVERGED
            else -> TeeCheckValueCopyKey.CHK_LEGACY_PATH_UNAVAILABLE
        },
    )
}

internal fun binderPatchModeValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.binderPatchMode
    return copyMessage(
        when {
            result.hookInstallFailed -> TeeCheckValueCopyKey.CHK_HOOK_INSTALLATION_FAILED
            !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
            !result.hookInstalled -> TeeCheckValueCopyKey.CHK_HOOK_UNAVAILABLE
            result.leafDiffers -> TeeCheckValueCopyKey.CHK_LEAF_DIFFERED_GENERATE_GET
            result.chainDiffers -> TeeCheckValueCopyKey.CHK_CHAIN_DIFFERED_GENERATE_GET
            result.generateMaterialAvailable && result.keyEntryMaterialAvailable ->
                TeeCheckValueCopyKey.CHK_GENERATE_GET_ALIGNED
            else -> TeeCheckValueCopyKey.CHK_CAPTURE_UNAVAILABLE
        },
    )
}
