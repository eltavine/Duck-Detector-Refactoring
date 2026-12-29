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

import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceTopic
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey

internal fun basicCheckItems(
    artifacts: TeeScanArtifacts,
    policyHardIndicators: List<TeeEvidenceItem>,
    policySoftIndicators: List<TeeEvidenceItem>,
    supplementaryIndicators: List<TeeEvidenceItem>,
): List<TeeEvidenceItem> = buildList {
    add(
        fact(
            "Indicators",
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
            topic = TeeEvidenceTopic.INDICATORS,
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_INDICATORS,
                indicatorValueCopy(
                    policyHardIndicators = policyHardIndicators,
                    policySoftIndicators = policySoftIndicators,
                    supplementaryIndicators = supplementaryIndicators,
                ),
            ),
        )
    )
    add(
        fact(
            "Key pair",
            keyPairValue(artifacts),
            keyPairLevel(artifacts),
            copy = evidenceCopy(TeeRowCopyKey.ROW_KEY_PAIR, keyPairValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "AES-GCM",
            aesGcmValue(artifacts),
            aesGcmLevel(artifacts),
            copy = evidenceCopy(TeeRowCopyKey.ROW_AES_GCM, aesGcmValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "Lifecycle",
            lifecycleValue(artifacts),
            lifecycleLevel(artifacts),
            copy = evidenceCopy(TeeRowCopyKey.ROW_LIFECYCLE, lifecycleValueCopy(artifacts)),
        ),
    )
    add(
        fact(
            "KeyMint crypto",
            keyMintCryptoValue(artifacts),
            keyMintCryptoLevel(artifacts),
            hiddenCopyText = keyMintCryptoDiagnosticCopyText(artifacts),
            copy = evidenceCopy(TeeRowCopyKey.ROW_KEYMINT_CRYPTO, keyMintCryptoValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "Timing",
            timingValue(artifacts),
            if (artifacts.timing.suspicious) TeeSignalLevel.WARN else TeeSignalLevel.INFO,
            topic = TeeEvidenceTopic.TIMING,
            copy = evidenceCopy(TeeRowCopyKey.ROW_TIMING, timingValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "Timing side-channel",
            timingSideChannelValue(artifacts),
            timingSideChannelLevel(artifacts),
            hiddenCopyText = artifacts.timingSideChannel.stackCopyPayload,
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_TIMING_SIDE_CHANNEL,
                timingSideChannelValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Oversized challenge",
            oversizedChallengeValue(artifacts),
            oversizedChallengeLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_OVERSIZED_CHALLENGE,
                oversizedChallengeValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "TEE Simulator generate-mode fingerprint",
            generateModeAnomalyValue(artifacts),
            generateModeAnomalyLevel(artifacts),
            hiddenCopyText = artifacts.generateModeParcelFingerprint.diagnosticCopyText,
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_TEE_SIMULATOR_GENERATE_MODE,
                generateModeAnomalyCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Keybox",
            keyboxValue(artifacts),
            keyboxLevel(artifacts),
            copy = evidenceCopy(TeeRowCopyKey.ROW_KEYBOX, keyboxValueCopy(artifacts)),
        ),
    )
    add(
        fact(
            "ImportKey narrative",
            importKeyRetainedAttestationNarrativeValue(artifacts),
            importKeyRetainedAttestationNarrativeLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_IMPORTKEY_NARRATIVE,
                importKeyNarrativeValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            if (keyMintRuntimeIdentityMismatch(artifacts)) {
                "KeyMint runtime identity"
            } else {
                "KeyMint VINTF"
            },
            vintfKeyMintVersionValue(artifacts),
            vintfKeyMintVersionLevel(artifacts),
            hiddenCopyText = artifacts.vintfKeyMintVersion.diagnosticCopyText,
            copy = evidenceCopy(
                if (keyMintRuntimeIdentityMismatch(artifacts)) {
                    TeeRowCopyKey.ROW_KEYMINT_RUNTIME_IDENTITY
                } else {
                    TeeRowCopyKey.ROW_KEYMINT_VINTF
                },
                vintfKeyMintVersionValueCopy(artifacts),
            ),
        ),
    )
}
