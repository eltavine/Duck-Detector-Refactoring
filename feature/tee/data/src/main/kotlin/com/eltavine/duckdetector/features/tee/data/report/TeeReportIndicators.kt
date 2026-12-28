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

import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeePatchState
import com.eltavine.duckdetector.features.tee.domain.TeeSignal
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceItemCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey

internal fun determineVerdict(
    artifacts: TeeScanArtifacts,
    policyHardIndicators: List<TeeEvidenceItem>,
    policySoftIndicators: List<TeeEvidenceItem>,
): TeeVerdict {
    val tier = effectiveTier(artifacts)
    return when {
        policyHardIndicators.isNotEmpty() -> TeeVerdict.TAMPERED
        tier == TeeTier.NONE -> TeeVerdict.BROKEN
        tier == TeeTier.SOFTWARE -> TeeVerdict.BROKEN
        tier == TeeTier.UNKNOWN && artifacts.snapshot.rawCertificates.isEmpty() -> TeeVerdict.BROKEN
        policySoftIndicators.isNotEmpty() -> TeeVerdict.SUSPICIOUS
        tier == TeeTier.TEE || tier == TeeTier.STRONGBOX -> TeeVerdict.CONSISTENT
        else -> TeeVerdict.INCONCLUSIVE
    }
}

internal fun collectPolicyHardIndicators(artifacts: TeeScanArtifacts): List<TeeEvidenceItem> {
    return buildList {
        val challengeMismatch = artifacts.snapshot.errorMessage == null &&
            artifacts.snapshot.trustedAttestationIndex != null && !artifacts.snapshot.challengeVerified
        certificatePaths(artifacts).forEach { (label, result) ->
            val alreadyReported = label == "Main" && (!artifacts.trust.chainSignatureValid || challengeMismatch)
            val unavailable = label == "StrongBox" && strongBoxCertificatePathUnavailable(artifacts)
            if (!result.verified && !result.unsupportedIssuer && !alreadyReported && !unavailable) {
                val titleKey = if (label == "Main") {
                    TeeRowCopyKey.ROW_MAIN_CERTIFICATE_PATH
                } else {
                    TeeRowCopyKey.ROW_STRONGBOX_CERTIFICATE_PATH
                }
                add(
                    fact(
                        "$label certificate path",
                        "$label certificate path: ${result.detail}",
                        TeeSignalLevel.FAIL,
                        copy = TeeEvidenceItemCopy(
                            title = rowMessage(titleKey),
                            body = copyMessage(
                                TeeIndicatorCopyKey.IND_CERT_PATH_DETAIL,
                                nested(rowMessage(titleKey)),
                                rawArg(result.detail),
                            ),
                        ),
                    )
                )
            }
        }
        if (!artifacts.trust.chainSignatureValid) {
            add(
                fact(
                    "Chain signature",
                    "Certificate signatures did not verify locally.",
                    TeeSignalLevel.FAIL,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_CHAIN_SIGNATURE,
                        copyMessage(TeeIndicatorCopyKey.IND_CHAIN_SIGNATURE_BODY),
                    ),
                )
            )
        }
        if (challengeMismatch) {
            add(
                fact(
                    "Challenge",
                    "Attestation challenge did not match the local request.",
                    TeeSignalLevel.FAIL,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_CHALLENGE,
                        copyMessage(TeeIndicatorCopyKey.IND_CHALLENGE_MISMATCH_BODY),
                    ),
                )
            )
        }
        if (artifacts.bootConsistency.vbmetaDigestMismatch) {
            add(
                fact(
                    "Boot consistency",
                    "Attested verifiedBootHash did not match ro.boot.vbmeta.digest.",
                    TeeSignalLevel.FAIL,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_BOOT_CONSISTENCY,
                        copyMessage(TeeIndicatorCopyKey.IND_BOOT_HASH_MISMATCH_BODY),
                    ),
                )
            )
        }
        if (artifacts.bootConsistency.vbmetaDigestMissingWhileAttestedHashPresent) {
            add(
                fact(
                    "Boot consistency",
                    "Attested verifiedBootHash was present, but ro.boot.vbmeta.digest was empty.",
                    TeeSignalLevel.FAIL,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_BOOT_CONSISTENCY,
                        copyMessage(TeeIndicatorCopyKey.IND_BOOT_DIGEST_EMPTY_BODY),
                    ),
                )
            )
        }
        if (artifacts.bootConsistency.verifiedBootHashAllZeros) {
            add(
                fact(
                    "Verified boot hash",
                    "Attested verifiedBootHash was all zeros.",
                    TeeSignalLevel.FAIL,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_VERIFIED_BOOT_HASH,
                        copyMessage(TeeIndicatorCopyKey.IND_VERIFIED_BOOT_HASH_ZERO_BODY),
                    ),
                )
            )
        }
        if (artifacts.bootConsistency.verifiedBootKeyAllZeros) {
            add(
                fact(
                    "Verified boot key",
                    "Attested verifiedBootKey was all zeros.",
                    TeeSignalLevel.FAIL,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_VERIFIED_BOOT_KEY,
                        copyMessage(TeeIndicatorCopyKey.IND_VERIFIED_BOOT_KEY_ZERO_BODY),
                    ),
                )
            )
        }
        if (hasHardRevocation(artifacts)) {
            add(
                fact(
                    "Revocation",
                    "Revocation data matched certificate serials from the chain.",
                    TeeSignalLevel.FAIL,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_REVOCATION,
                        copyMessage(TeeIndicatorCopyKey.IND_REVOCATION_SERIAL_MATCH_BODY),
                    ),
                )
            )
        }
        if (artifacts.soter.damaged) {
            add(
                fact(
                    "Soter",
                    artifacts.soter.summary,
                    TeeSignalLevel.FAIL,
                    copy = evidenceCopy(TeeRowCopyKey.ROW_SOTER, artifacts.soter.summaryCopy ?: rawBody(artifacts.soter.summary)),
                )
            )
        }
    }
}

internal fun collectPolicySoftIndicators(
    artifacts: TeeScanArtifacts,
    patchState: TeePatchState,
): List<TeeEvidenceItem> {
    return buildList {
        artifacts.snapshot.errorMessage?.takeIf { it.isNotBlank() }?.let { message ->
            add(
                fact(
                    "Collector",
                    message,
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(TeeRowCopyKey.ROW_COLLECTOR, rawBody(message)),
                )
            )
        }
        artifacts.trust.issuerMismatches.filter {
            artifacts.chainValidation.verified
        }.forEach { mismatch ->
            add(
                fact(
                    "Issuer path",
                    mismatch,
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(TeeRowCopyKey.ROW_ISSUER_PATH, rawBody(mismatch)),
                )
            )
        }
        artifacts.trust.enforcedValidityIssues.filter { artifacts.chainValidation.verified }.forEach { issue ->
            add(
                fact(
                    "Certificate validity",
                    issue.summary,
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_CERTIFICATE_VALIDITY,
                        certificateValidityIssueCopy(issue),
                    ),
                )
            )
        }
        if (artifacts.strongBox.requested) {
            artifacts.strongBox.chainValidation.trust.enforcedValidityIssues.filter {
                artifacts.strongBox.chainValidation.verified
            }.forEach { issue ->
                add(
                    fact(
                        "StrongBox certificate validity",
                        issue.summary,
                        TeeSignalLevel.WARN,
                        copy = evidenceCopy(
                            TeeRowCopyKey.ROW_STRONGBOX_CERTIFICATE_VALIDITY,
                            certificateValidityIssueCopy(issue),
                        ),
                    )
                )
            }
        }
        if (artifacts.chainStructure.provisioningConsistencyIssue &&
            artifacts.chainValidation.verified) {
            add(
                fact(
                    "Provisioning layout",
                    "Provisioning info was not adjacent to the trusted attestation certificate.",
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_PROVISIONING_LAYOUT,
                        copyMessage(TeeIndicatorCopyKey.IND_PROVISIONING_LAYOUT_BODY),
                    ),
                )
            )
        }
        if (artifacts.oversizedChallenge.acceptedOversizedChallenge) {
            add(
                fact(
                    "Oversized challenge",
                    "Attestation accepted oversized challenge sizes: ${artifacts.oversizedChallenge.acceptedSizesLabel()}.",
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_OVERSIZED_CHALLENGE,
                        copyMessage(
                            TeeIndicatorCopyKey.IND_OVERSIZED_CHALLENGE_ACCEPTED_BODY,
                            rawArg(artifacts.oversizedChallenge.acceptedSizesLabel()),
                        ),
                    ),
                )
            )
        }
        artifacts.rkp.consistencyIssue?.takeIf {
            artifacts.chainValidation.verified
        }?.let { issue ->
            add(
                fact(
                    "RKP consistency",
                    issue,
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(TeeRowCopyKey.ROW_RKP_CONSISTENCY, rawBody(issue)),
                )
            )
        }
        rkpVerifiedBootFact(artifacts.rkp)?.takeIf { it.level == TeeSignalLevel.WARN }?.let(::add)
        if (hasLocalMassAbuseRevocation(artifacts)) {
            add(
                fact(
                    "Revocation",
                    "Built-in local revocation floor matched a certificate serial associated with mass abuse.",
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_REVOCATION,
                        copyMessage(TeeIndicatorCopyKey.IND_REVOCATION_MASS_ABUSE_BODY),
                    ),
                )
            )
        }
    }
}

internal fun buildSignals(
    artifacts: TeeScanArtifacts,
    patchState: TeePatchState,
    policyHardIndicators: List<TeeEvidenceItem>,
    policySoftIndicators: List<TeeEvidenceItem>,
    supplementaryIndicators: List<TeeEvidenceItem>,
): List<TeeSignal> {
    return buildList {
        add(
            TeeSignal(
                "Local chain",
                certificatePathValue(artifacts),
                localTrustChainLevel(artifacts),
                copy = signalCopy(TeeRowCopyKey.ROW_LOCAL_CHAIN, certificatePathCopy(artifacts)),
            )
        )
        add(
            TeeSignal(
                "Boot",
                bootSignalValue(artifacts),
                bootSignalLevel(artifacts),
                copy = signalCopy(TeeRowCopyKey.ROW_BOOT, bootSignalCopy(artifacts)),
            )
        )
        add(
            TeeSignal(
                "Signals",
                indicatorValue(
                    policyHardIndicators = policyHardIndicators,
                    policySoftIndicators = policySoftIndicators,
                    supplementaryIndicators = supplementaryIndicators,
                ),
                indicatorLevel(
                    policyHardIndicators = policyHardIndicators,
                    policySoftIndicators = policySoftIndicators,
                    supplementaryIndicators = supplementaryIndicators,
                ),
                copy = signalCopy(
                    TeeRowCopyKey.ROW_SIGNALS,
                    indicatorValueCopy(policyHardIndicators, policySoftIndicators, supplementaryIndicators),
                ),
            ),
        )
        when (generateModeAnomalyState(artifacts)) {
            GenerateModeAnomalyState.MATCHED ->
                add(
                    TeeSignal(
                        "TEE Simulator generate-mode fingerprint",
                        "Matched",
                        TeeSignalLevel.FAIL,
                        copy = signalCopy(
                            TeeRowCopyKey.ROW_TEE_SIMULATOR_GENERATE_MODE,
                            modeSignalCopy(artifacts)!!,
                        ),
                    )
                )

            GenerateModeAnomalyState.REVIEW ->
                add(
                    TeeSignal(
                        "TEE Simulator generate-mode fingerprint",
                        "Review",
                        TeeSignalLevel.WARN,
                        copy = signalCopy(
                            TeeRowCopyKey.ROW_TEE_SIMULATOR_GENERATE_MODE,
                            modeSignalCopy(artifacts)!!,
                        ),
                    )
                )

            GenerateModeAnomalyState.CLEAN, GenerateModeAnomalyState.UNAVAILABLE -> Unit
        }
        add(
            TeeSignal(
                "CRL",
                crlSignalValue(artifacts),
                crlSignalLevel(artifacts),
                copy = signalCopy(TeeRowCopyKey.ROW_CRL, crlSignalCopy(artifacts)),
            )
        )
        if (artifacts.native.trickyStoreDetected || artifacts.native.leafDerPrimaryDetected || artifacts.native.leafDerSecondaryDetected) {
            add(
                TeeSignal(
                    "Native",
                    nativeSignalValue(artifacts),
                    nativeSignalLevel(artifacts),
                    copy = signalCopy(TeeRowCopyKey.ROW_NATIVE, nativeSignalCopy(artifacts)),
                )
            )
        }
        if (artifacts.keystore2Hook.available || artifacts.keystore2Hook.javaHookDetected) {
            add(
                TeeSignal(
                    "Keystore2",
                    keystore2Value(artifacts),
                    if (artifacts.keystore2Hook.javaHookDetected) TeeSignalLevel.FAIL else TeeSignalLevel.INFO,
                    copy = signalCopy(TeeRowCopyKey.ROW_KEYSTORE2, keystore2SignalCopy(artifacts)),
                ),
            )
        }
    }
}
