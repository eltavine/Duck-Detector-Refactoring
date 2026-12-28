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

internal fun leafCheckItems(artifacts: TeeScanArtifacts): List<TeeEvidenceItem> = buildList {
    add(
        fact(
            "Operation path",
            operationErrorPathValue(artifacts),
            operationErrorPathLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_OPERATION_PATH,
                operationErrorPathValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Biometric TEE",
            biometricIntegrationValue(artifacts),
            biometricIntegrationLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_BIOMETRIC_TEE,
                biometricIntegrationValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Binder hook",
            binderHookBootstrapValue(artifacts),
            binderHookBootstrapLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_BINDER_HOOK,
                binderHookBootstrapValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Patch mode",
            binderPatchModeValue(artifacts),
            binderPatchModeLevel(artifacts),
            copy = evidenceCopy(TeeRowCopyKey.ROW_PATCH_MODE, binderPatchModeValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "Binder chain",
            binderChainConsistencyValue(artifacts),
            binderChainConsistencyLevel(artifacts),
            copy = evidenceCopy(TeeRowCopyKey.ROW_BINDER_CHAIN, binderChainConsistencyValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "Update path",
            updateSubcomponentValue(artifacts),
            updateSubcomponentLevel(artifacts),
            copy = evidenceCopy(TeeRowCopyKey.ROW_UPDATE_PATH, updateSubcomponentValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "Update persistence",
            updateSubcomponentStaleResponsePersistenceValue(artifacts),
            updateSubcomponentStaleResponsePersistenceLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_UPDATE_PERSISTENCE,
                updateSubcomponentStaleResponsePersistenceValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Pruning",
            pruningValue(artifacts),
            TeeSignalLevel.INFO,
            copy = evidenceCopy(TeeRowCopyKey.ROW_PRUNING, pruningValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "Dual algorithm",
            dualAlgorithmValue(artifacts),
            TeeSignalLevel.INFO,
            copy = evidenceCopy(TeeRowCopyKey.ROW_DUAL_ALGORITHM, dualAlgorithmValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "ID attestation",
            idAttestationValue(artifacts),
            if (artifacts.idAttestation.mismatches.isNotEmpty()) TeeSignalLevel.WARN else TeeSignalLevel.INFO,
            copy = evidenceCopy(TeeRowCopyKey.ROW_ID_ATTESTATION, idAttestationValueCopy(artifacts)),
        )
    )
    add(strongBoxFact(artifacts))
    add(
        fact(
            "Native",
            nativeValue(artifacts),
            nativeSignalLevel(artifacts),
            topic = TeeEvidenceTopic.NATIVE,
            copy = evidenceCopy(TeeRowCopyKey.ROW_NATIVE, nativeValueCopy(artifacts)),
        ),
    )
    add(
        fact(
            "Soter",
            artifacts.soter.summary,
            soterLevel(artifacts),
            topic = TeeEvidenceTopic.SOTER,
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_SOTER,
                artifacts.soter.summaryCopy ?: rawBody(artifacts.soter.summary),
            ),
        ),
    )
}

internal fun checkItems(
    artifacts: TeeScanArtifacts,
    policyHardIndicators: List<TeeEvidenceItem>,
    policySoftIndicators: List<TeeEvidenceItem>,
    supplementaryIndicators: List<TeeEvidenceItem>,
): List<TeeEvidenceItem> =
    basicCheckItems(
        artifacts = artifacts,
        policyHardIndicators = policyHardIndicators,
        policySoftIndicators = policySoftIndicators,
        supplementaryIndicators = supplementaryIndicators,
    ) + deepCheckItems(artifacts) + leafCheckItems(artifacts)
