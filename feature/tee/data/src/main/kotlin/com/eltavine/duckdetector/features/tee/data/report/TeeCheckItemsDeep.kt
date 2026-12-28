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

internal fun deepCheckItems(artifacts: TeeScanArtifacts): List<TeeEvidenceItem> = buildList {
    add(
        fact(
            "Cert post-processing",
            postProcessingValue(artifacts),
            postProcessingLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_CERT_POST_PROCESSING,
                postProcessingValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "RKP manufacturer",
            rkpProvisionedManufacturerValue(artifacts),
            rkpProvisionedManufacturerLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_RKP_MANUFACTURER,
                rkpManufacturerDetailCopy(artifacts.rkpProvisionedManufacturer),
            ),
        )
    )
    add(
        fact(
            "Module hash",
            supplementaryAttestationInfoValue(artifacts),
            supplementaryAttestationInfoLevel(artifacts),
            hiddenCopyText = artifacts.supplementaryAttestationInfo.diagnosticCopyText,
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_MODULE_HASH,
                supplementaryAttestationInfoValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Grant isolated-domain",
            grantDomainFullChainSplitValue(artifacts),
            grantDomainFullChainSplitLevel(artifacts),
            hiddenCopyText = artifacts.grantDomainFullChainSplit.diagnosticCopyText
                .takeIf { it.isNotBlank() },
            grant = isolatedDomainGrantEvidence(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_GRANT_ISOLATED_DOMAIN,
                grantDomainFullChainSplitValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Grant caller binding",
            syntheticGrantGranteeBlindReadbackValue(artifacts),
            syntheticGrantGranteeBlindReadbackLevel(artifacts),
            hiddenCopyText = artifacts.syntheticGrantGranteeBlindReadback.diagnosticCopyText
                .takeIf { it.isNotBlank() },
            grant = callerBindingGrantEvidence(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_GRANT_CALLER_BINDING,
                syntheticGrantGranteeBlindReadbackValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Grant access vector",
            syntheticGrantGetKeyEntryAccessVectorBlindnessValue(artifacts),
            syntheticGrantGetKeyEntryAccessVectorBlindnessLevel(artifacts),
            hiddenCopyText = artifacts.syntheticGrantGetKeyEntryAccessVectorBlindness.diagnosticCopyText
                .takeIf { it.isNotBlank() },
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_GRANT_ACCESS_VECTOR,
                syntheticGrantGetKeyEntryAccessVectorBlindnessValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Grant self-domain",
            grantSelfDomainFullChainSplitValue(artifacts),
            grantSelfDomainFullChainSplitLevel(artifacts),
            hiddenCopyText = artifacts.grantSelfDomainFullChainSplit.diagnosticCopyText
                .takeIf { it.isNotBlank() },
            grant = selfDomainGrantEvidence(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_GRANT_SELF_DOMAIN,
                grantSelfDomainFullChainSplitValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Keystore2",
            keystore2Value(artifacts),
            if (artifacts.keystore2Hook.javaHookDetected) TeeSignalLevel.FAIL else TeeSignalLevel.INFO,
            copy = evidenceCopy(TeeRowCopyKey.ROW_KEYSTORE2, keystore2ValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "Legacy keystore",
            legacyKeystorePathValue(artifacts),
            legacyKeystorePathLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_LEGACY_KEYSTORE,
                legacyKeystorePathValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "listEntries",
            listEntriesConsistencyValue(artifacts),
            listEntriesConsistencyLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_LIST_ENTRIES,
                listEntriesConsistencyValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "listEntriesBatched",
            listEntriesBatchedValue(artifacts),
            listEntriesBatchedLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_LIST_ENTRIES_BATCHED,
                listEntriesBatchedValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Metadata key",
            keyMetadataSemanticsValue(artifacts),
            keyMetadataSemanticsLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_METADATA_KEY,
                keyMetadataSemanticsValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Metadata shape",
            keyMetadataShapeValue(artifacts),
            keyMetadataShapeLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_METADATA_SHAPE,
                keyMetadataShapeValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Pure cert",
            pureCertificateValue(artifacts),
            pureCertificateLevel(artifacts),
            copy = evidenceCopy(TeeRowCopyKey.ROW_PURE_CERT, pureCertificateValueCopy(artifacts)),
        )
    )
    add(
        fact(
            "Pure cert level",
            pureCertificateTopLevelSecurityValue(artifacts),
            pureCertificateTopLevelSecurityLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_PURE_CERT_LEVEL,
                pureCertificateTopLevelSecurityValueCopy(artifacts),
            ),
        )
    )
    add(
        fact(
            "Pure cert metadata",
            pureCertificateMetadataSecurityValue(artifacts),
            pureCertificateMetadataSecurityLevel(artifacts),
            copy = evidenceCopy(
                TeeRowCopyKey.ROW_PURE_CERT_METADATA,
                pureCertificateMetadataSecurityValueCopy(artifacts),
            ),
        ),
    )
}
