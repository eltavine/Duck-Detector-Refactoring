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

import com.eltavine.duckdetector.features.tee.data.verification.keystore.SupplementaryAttestationInfoAnomalyKind
import com.eltavine.duckdetector.features.tee.data.verification.keystore.UpdateSubcomponentStaleResponseAnomalyKind
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey

internal fun MutableList<TeeEvidenceItem>.addKeystoreIndicators(artifacts: TeeScanArtifacts) {
    if (artifacts.keystore2Hook.javaHookDetected) {
        add(
            fact(
                "Keystore2",
                "Binder reply fingerprint matched a Java-hook style path.",
                TeeSignalLevel.FAIL,
                copy = evidenceCopy(
                    TeeRowCopyKey.ROW_KEYSTORE2,
                    copyMessage(TeeIndicatorCopyKey.IND_KEYSTORE2_JAVA_HOOK_BODY),
                ),
            )
        )
    }
    if (legacyKeystorePathLevel(artifacts) == TeeSignalLevel.FAIL) {
        add(
            fact(
                "Legacy keystore",
                when {
                    artifacts.legacyKeystorePath.suspiciousLeafIssuerSpki ->
                        "Legacy leaf and issuer public keys were identical."
                    artifacts.legacyKeystorePath.certificateChainTooShort ->
                        "Legacy Java certificate chain has no issuer."
                    artifacts.legacyKeystorePath.hookLeafMissing ->
                        "Keystore1: neither USRCERT_ nor CACERT_ supplied a leaf after key generation."
                    artifacts.legacyKeystorePath.hookInstallFailed ->
                        "Legacy Keystore1 Binder hook bootstrap failed."
                    artifacts.legacyKeystorePath.executionFailed ->
                        "Legacy Keystore1 key-generation or chain-reading lifecycle failed."
                    else -> "Legacy USRCERT_/CACERT_ path diverged from the Java KeyStore certificate chain."
                },
                TeeSignalLevel.FAIL,
                copy = legacyKeystoreIndicatorCopy(artifacts),
            )
        )
    }
    if (artifacts.listEntriesConsistency.executed &&
        (artifacts.listEntriesConsistency.inconsistent || artifacts.listEntriesConsistency.badParcelableLikeCrash)
    ) {
        add(
            fact(
                "listEntries",
                "containsAlias()/aliases() diverged or crashed with a BadParcelable-style path.",
                TeeSignalLevel.FAIL,
                copy = evidenceCopy(
                    TeeRowCopyKey.ROW_LIST_ENTRIES,
                    copyMessage(TeeIndicatorCopyKey.IND_LIST_ENTRIES_DIVERGED_BODY),
                ),
            )
        )
    }
    if (artifacts.listEntriesBatched.executed &&
        (artifacts.listEntriesBatched.cursorEchoed || artifacts.listEntriesBatched.expectedNextMissing)
    ) {
        add(
            fact(
                "listEntriesBatched",
                "Keystore2 listEntriesBatched(startPastAlias) diverged from expected cursor semantics.",
                if (artifacts.listEntriesBatched.cursorEchoed) TeeSignalLevel.FAIL else TeeSignalLevel.WARN,
                copy = evidenceCopy(
                    TeeRowCopyKey.ROW_LIST_ENTRIES_BATCHED,
                    copyMessage(TeeIndicatorCopyKey.IND_LIST_ENTRIES_BATCHED_DIVERGED_BODY),
                ),
            )
        )
    }
    if (artifacts.keyMetadataSemantics.executed &&
        (!artifacts.keyMetadataSemantics.usesKeyIdDomain || !artifacts.keyMetadataSemantics.aliasCleared)
    ) {
        add(
            fact(
                "Key metadata",
                "Keystore2 metadata.key did not normalize to KEY_ID semantics.",
                TeeSignalLevel.FAIL,
                copy = evidenceCopy(
                    TeeRowCopyKey.ROW_KEY_METADATA,
                    copyMessage(TeeIndicatorCopyKey.IND_METADATA_KEY_ID_BODY),
                ),
            )
        )
    }
    if (artifacts.keyMetadataShape.executed &&
        (!artifacts.keyMetadataShape.modificationTimeValid || !artifacts.keyMetadataShape.hasOriginTag)
    ) {
        add(
            fact(
                "Key metadata",
                "Keystore2 metadata omitted expected modification time or ORIGIN authorization tags.",
                TeeSignalLevel.FAIL,
                copy = evidenceCopy(
                    TeeRowCopyKey.ROW_KEY_METADATA,
                    copyMessage(TeeIndicatorCopyKey.IND_METADATA_FIELDS_BODY),
                ),
            )
        )
    }
    if (artifacts.keyboxImport.executed && !artifacts.keyboxImport.markerPreserved) {
        add(
            fact(
                "Keybox import",
                "Imported marker certificate came back rewritten.",
                TeeSignalLevel.FAIL,
                copy = evidenceCopy(
                    TeeRowCopyKey.ROW_KEYBOX_IMPORT,
                    copyMessage(TeeIndicatorCopyKey.IND_KEYBOX_MARKER_REWRITTEN_BODY),
                ),
            )
        )
    }
    if (artifacts.importKeyRetainedAttestationNarrative.executed &&
        artifacts.importKeyRetainedAttestationNarrative.retainedNarrativeDetected
    ) {
        add(
            fact(
                "ImportKey narrative",
                "ImportKey retained attestation narrative detected.",
                TeeSignalLevel.FAIL,
                copy = evidenceCopy(
                    TeeRowCopyKey.ROW_IMPORTKEY_NARRATIVE,
                    copyMessage(TeeIndicatorCopyKey.IND_IMPORTKEY_NARRATIVE_BODY),
                ),
            )
        )
    }
    when (artifacts.supplementaryAttestationInfo.anomalyKind) {
        SupplementaryAttestationInfoAnomalyKind.MISSING_ATTESTATION_MODULE_HASH -> {
            add(
                fact(
                    "Module hash",
                    "getSupplementaryAttestationInfo(MODULE_HASH) returned module info, but attestation omitted MODULE_HASH.",
                    TeeSignalLevel.WARN,
                    hiddenCopyText = artifacts.supplementaryAttestationInfo.diagnosticCopyText,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_MODULE_HASH,
                        copyMessage(TeeIndicatorCopyKey.IND_MODULE_HASH_OMITTED_BODY),
                    ),
                )
            )
        }
        SupplementaryAttestationInfoAnomalyKind.MISMATCH -> {
            add(
                fact(
                    "Module hash",
                    "Attested MODULE_HASH did not match getSupplementaryAttestationInfo(MODULE_HASH).",
                    TeeSignalLevel.WARN,
                    hiddenCopyText = artifacts.supplementaryAttestationInfo.diagnosticCopyText,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_MODULE_HASH,
                        copyMessage(TeeIndicatorCopyKey.IND_MODULE_HASH_MISMATCH_BODY),
                    ),
                )
            )
        }
        SupplementaryAttestationInfoAnomalyKind.UNEXPECTED_ATTESTATION_MODULE_HASH -> {
            add(
                fact(
                    "Module hash",
                    "Attestation carried MODULE_HASH while getSupplementaryAttestationInfo(MODULE_HASH) was unavailable.",
                    TeeSignalLevel.WARN,
                    hiddenCopyText = artifacts.supplementaryAttestationInfo.diagnosticCopyText,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_MODULE_HASH,
                        copyMessage(TeeIndicatorCopyKey.IND_MODULE_HASH_UNEXPECTED_BODY),
                    ),
                )
            )
        }
        SupplementaryAttestationInfoAnomalyKind.NONE,
        SupplementaryAttestationInfoAnomalyKind.UNSUPPORTED -> Unit
    }
    if (
        artifacts.updateSubcomponentStaleResponsePersistence.anomalyKind ==
        UpdateSubcomponentStaleResponseAnomalyKind.STALE_TEE_RESPONSE_AFTER_KEY_ID_UPDATE
    ) {
        add(
            fact(
                "Update persistence",
                "UpdateSubcomponent stale TEE response persistence detected.",
                TeeSignalLevel.FAIL,
                copy = evidenceCopy(
                    TeeRowCopyKey.ROW_UPDATE_PERSISTENCE,
                    copyMessage(TeeIndicatorCopyKey.IND_UPDATE_PERSISTENCE_STALE_BODY),
                ),
            )
        )
    }
}
