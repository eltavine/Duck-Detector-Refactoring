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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.data.verification.keystore.CertificateComparison
import com.eltavine.duckdetector.features.tee.data.verification.keystore.PurposeObservation
import com.eltavine.duckdetector.features.tee.data.verification.keystore.PurposeReadback
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel

internal fun MutableList<TeeEvidenceItem>.addKeyMaterialAndBinderIndicators(artifacts: TeeScanArtifacts) {
    if (artifacts.pairConsistency.signingFailed) {
        add(
            fact(
                "Key pair signing",
                artifacts.pairConsistency.detail,
                TeeSignalLevel.FAIL,
                copy = keyPairSigningIndicatorCopy(artifacts),
            )
        )
    } else if (artifacts.pairConsistency.executed && !artifacts.pairConsistency.keyMatchesCertificate) {
        add(
            fact(
                "Key pair",
                "Leaf certificate key did not verify fresh local signatures.",
                TeeSignalLevel.FAIL,
                copy = keyPairIndicatorCopy(),
            )
        )
    }
    if (artifacts.aesGcm.executed && !artifacts.aesGcm.roundTripSucceeded) {
        add(
            fact(
                "AES-GCM",
                "AndroidKeyStore AES-GCM round-trip failed.",
                TeeSignalLevel.FAIL,
                copy = aesGcmRoundTripIndicatorCopy(),
            )
        )
    }
    val aesGcmAuthorizationFailures = aesGcmAuthorizationFailures(artifacts.aesGcm)
    if (artifacts.aesGcm.executed && aesGcmAuthorizationFailures.isNotEmpty()) {
        add(
            fact(
                "AES-GCM",
                "AndroidKeyStore AES-GCM accepted unauthorized parameters: ${aesGcmAuthorizationFailures.joinToString("; ")}.",
                TeeSignalLevel.FAIL,
                copy = aesGcmUnauthorizedParamsIndicatorCopy(artifacts),
            )
        )
    }
    if (artifacts.aesGcm.executed && artifacts.aesGcm.insideSecureHardware == false) {
        add(
            fact(
                "AES-GCM",
                "AndroidKeyStore AES-GCM key was software-backed instead of secure hardware.",
                TeeSignalLevel.WARN,
                copy = aesGcmSoftwareBackedIndicatorCopy(),
            )
        )
    }
    if (artifacts.purposeObservation == PurposeObservation.ACCEPTED) {
        add(purposeFact(PurposeObservation.ACCEPTED))
    }
    if (artifacts.keyMetadataShape.purposeReadback == PurposeReadback.MIXED) {
        add(purposeReadbackFact(PurposeReadback.MIXED))
    }
    val keyMintCryptoFailures = keyMintCryptoFailures(artifacts)
    if (keyMintCryptoFailures.isNotEmpty()) {
        add(
            fact(
                "KeyMint crypto",
                "Hardware-backed KeyMint failed crypto capability checks: ${keyMintCryptoFailures.joinToString("; ")}.",
                TeeSignalLevel.FAIL,
                copy = keyMintCryptoIndicatorCopy(artifacts),
            )
        )
    }
    if (artifacts.lifecycle.executed &&
        (!artifacts.lifecycle.deleteRemovedAlias || !artifacts.lifecycle.regeneratedFreshMaterial)
    ) {
        add(
            fact(
                "Lifecycle",
                "Delete/regenerate behavior contradicted a clean keystore path.",
                TeeSignalLevel.FAIL,
                copy = lifecycleIndicatorCopy(),
            )
        )
    }
    if (artifacts.pureCertificate.executed && !artifacts.pureCertificate.pureCertificateReturnsNullKey) {
        add(
            fact(
                "Pure certificate",
                "getKey() returned a key object for a certificate-only entry.",
                TeeSignalLevel.FAIL,
                copy = pureCertificateKeyObjectIndicatorCopy(),
            )
        )
    }
    if (artifacts.pureCertificateSecurityLevel.executed &&
        artifacts.pureCertificateSecurityLevel.securityLevelPresent
    ) {
        add(
            fact(
                "Pure certificate",
                "Certificate-only entry exposed Keystore2 security-level metadata.",
                TeeSignalLevel.FAIL,
                copy = pureCertificateSecurityLevelIndicatorCopy(),
            )
        )
    }
    if (operationErrorPathLevel(artifacts) == TeeSignalLevel.FAIL) {
        add(
            fact(
                "Operation path",
                operationErrorPathStatus(artifacts.operationErrorPath) + ".",
                TeeSignalLevel.FAIL,
                copy = operationPathIndicatorCopy(artifacts),
            )
        )
    }
    if (artifacts.biometricIntegration.executed &&
        artifacts.biometricIntegration.strongBiometricAvailable &&
        (!artifacts.biometricIntegration.keyCreated || !artifacts.biometricIntegration.keyRetrieved)
    ) {
        add(
            fact(
                "Biometric TEE",
                "Strong biometric was available, but user-auth-bound key creation or retrieval failed.",
                TeeSignalLevel.FAIL,
                copy = biometricTeeIndicatorCopy(),
            )
        )
    }
    val chain = artifacts.binderChainConsistency
    val patch = artifacts.binderPatchMode
    // The existing independent check rows retain independent score contributions.
    if (binderHookBootstrapLevel(artifacts) == TeeSignalLevel.FAIL) {
        add(
            fact(
                "Binder hook",
                artifacts.binderHookBootstrap.detail,
                TeeSignalLevel.FAIL,
                copy = binderHookIndicatorCopy(artifacts),
            )
        )
    }
    if (binderChainConsistencyLevel(artifacts) == TeeSignalLevel.FAIL) {
        add(
            fact(
                "Binder chain",
                chain.detail,
                TeeSignalLevel.FAIL,
                copy = binderChainIndicatorCopy(artifacts),
            )
        )
    }
    if (binderPatchModeLevel(artifacts) == TeeSignalLevel.FAIL) {
        add(
            fact(
                "Patch mode",
                patch.detail,
                TeeSignalLevel.FAIL,
                copy = binderPatchModeIndicatorCopy(artifacts),
            )
        )
    }
    if (artifacts.legacyKeystorePath.hookInstallFailed) {
        add(
            fact(
                "Legacy Binder hook",
                artifacts.legacyKeystorePath.detail,
                TeeSignalLevel.WARN,
                copy = legacyBinderHookIndicatorCopy(artifacts),
            )
        )
    }
    if (artifacts.updateSubcomponent.keyNotFoundStyleFailure || grantUpdateSubcomponentFailed(artifacts)) {
        add(
            fact(
                "Update path",
                updateSubcomponentFailureSummary(artifacts),
                TeeSignalLevel.FAIL,
                copy = updatePathIndicatorCopy(artifacts),
            )
        )
    }
}

internal fun MutableList<TeeEvidenceItem>.addNativeAndStrongBoxIndicators(artifacts: TeeScanArtifacts) {
    if (artifacts.native.leafDerPrimaryDetected) {
        add(
            fact(
                "TS leaf DER",
                "Primary TrickyStore DER fingerprint matched locally.",
                TeeSignalLevel.FAIL,
                copy = tsLeafDerIndicatorCopy(),
            )
        )
    }
    // The GOT, prologue and honeypot checks each observe one mechanism, an intercepted binder ioctl in
    // this process, so together they are one finding. Only the process map hit is a separate mechanism.
    val ioctlInterception = buildList {
        if (artifacts.native.gotHookDetected) add("libbinder ioctl GOT entry differed from libc.")
        if (artifacts.native.inlineHookDetected) add("ioctl prologue looked patched or redirected.")
        if (artifacts.native.honeypotDetected) add("Keystore-style binder honeypot triggered abnormal ioctl timing.")
    }
    if (ioctlInterception.isNotEmpty()) {
        add(
            fact(
                "TrickyStore ioctl",
                ioctlInterception.joinToString(separator = " "),
                TeeSignalLevel.FAIL,
                copy = trickyStoreIoctlIndicatorCopy(artifacts),
            )
        )
    }
    if (artifacts.native.trickyStoreMapsHitDetected) {
        add(
            fact(
                "TrickyStore",
                "A library mapped into this process matched TrickyStore's name.",
                TeeSignalLevel.FAIL,
                copy = trickyStoreMappingIndicatorCopy(),
            )
        )
    }
    val strongBox = artifacts.strongBox
    strongBox.hardFailures.forEachIndexed { index, message ->
        add(
            if (index == 0 && strongBox.binderObservation?.failed == true) {
                strongBoxFact(artifacts)
            } else {
                fact(
                    "StrongBox",
                    message,
                    TeeSignalLevel.FAIL,
                    copy = strongBoxHardFailureIndicatorCopy(message),
                )
            },
        )
    }
}

internal fun strongBoxAvailabilityIndicator(artifacts: TeeScanArtifacts): TeeEvidenceItem? {
    val strongBox = artifacts.strongBox
    return if (strongBox.hardFailures.isEmpty() && strongBox.binderObservation != null &&
        strongBoxLevel(artifacts) == TeeSignalLevel.FAIL
    ) {
        strongBoxFact(artifacts)
    } else {
        null
    }
}

internal fun purposeFact(observation: PurposeObservation) = fact(
    "AndroidKeyStore purpose exclusivity",
    observation.description,
    when (observation) {
        PurposeObservation.ACCEPTED -> TeeSignalLevel.WARN
        PurposeObservation.REJECTED -> TeeSignalLevel.PASS
        else -> TeeSignalLevel.INFO
    },
)

internal fun purposeReadbackFact(state: PurposeReadback): TeeEvidenceItem {
    val label = "Keystore2 signing key purposes"
    return when (state) {
        PurposeReadback.MIXED -> fact(label,
            "Signing key metadata also reports ATTEST_KEY. Backend attribution is unknown.", TeeSignalLevel.WARN)
        PurposeReadback.CONSISTENT -> fact(label, "Signing key metadata reports no attestation purpose.", TeeSignalLevel.PASS)
        PurposeReadback.UNAVAILABLE -> fact(label, "No complete signing key authorization sample.", TeeSignalLevel.INFO)
    }
}
