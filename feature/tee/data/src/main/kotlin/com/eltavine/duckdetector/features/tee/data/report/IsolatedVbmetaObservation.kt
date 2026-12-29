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

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.capability.helperprocess.data.IsolatedVbmetaRead
import com.eltavine.duckdetector.capability.attestation.data.AttestationSnapshot
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.features.tee.data.verification.crl.CrlStatusResult
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText

enum class IsolatedVbmetaState { NOT_RUN, UNAVAILABLE, MATCH, MISMATCH }

data class IsolatedVbmetaObservation(
    val state: IsolatedVbmetaState = IsolatedVbmetaState.NOT_RUN,
    val detail: String = "Not run.",
    /** Typed form of [detail]; null when the detail quotes a raw helper diagnostic. */
    val detailCopy: TeeText? = DomainCopyText.Message(TeeValueCopyKey.VAL_ISOLATED_NOT_RUN),
) {
    companion object {
        // CTS KeyAttestationTest.checkRootOfTrust / checkVerifiedBootHash:
        // required for products launched at API 34+, not merely upgraded to 34.
        // If the launch property cannot be read, do not infer a launch version.
        internal fun trustedReference(
            snapshot: AttestationSnapshot,
            trust: CertificateTrustResult,
            crl: CrlStatusResult,
            firstApiLevel: Int?,
            chainVerified: Boolean,
        ): String? {
            if (firstApiLevel == null || firstApiLevel < 34 ||
                !chainVerified ||
                !trust.googleRootMatched || !trust.chainSignatureValid ||
                trust.issuerMismatches.isNotEmpty() || trust.enforcedValidityIssues.isNotEmpty() ||
                crl.revokedCertificates.isNotEmpty() || !snapshot.challengeVerified ||
                snapshot.attestationTier !in setOf(TeeTier.TEE, TeeTier.STRONGBOX) ||
                snapshot.keymasterTier != snapshot.attestationTier
            ) return null
            val root = snapshot.rootOfTrust ?: return null
            if (root.deviceLocked != true || !root.verifiedBootState.equals("Verified", ignoreCase = true)) return null
            return root.verifiedBootHashHex?.takeIf { hash ->
                hash.length == 64 && hash.all { it in '0'..'9' || it.lowercaseChar() in 'a'..'f' } &&
                    hash.any { it != '0' }
            }
        }

        internal fun compare(main: String?, isolated: IsolatedVbmetaRead, trustedHash: String? = null): IsolatedVbmetaObservation {
            fun valid(value: String?): String? = value?.lowercase()?.takeIf {
                (it.length == 64 || it.length == 128) && it.all { c -> c in '0'..'9' || c in 'a'..'f' }
            }
            val left = valid(main)
            val right = valid(isolated.value)
            val attested = valid(trustedHash)?.takeUnless { it.all { c -> c == '0' } }
            if (isolated.uid == null || right == null) {
                return IsolatedVbmetaObservation(IsolatedVbmetaState.UNAVAILABLE,
                    if (isolated.uid == null) isolated.detail else "Isolated digest absent or invalid.",
                    if (isolated.uid == null) null else DomainCopyText.Message(TeeValueCopyKey.VAL_ISOLATED_DIGEST_INVALID))
            }
            if (attested != null && right != attested) {
                return IsolatedVbmetaObservation(IsolatedVbmetaState.MISMATCH,
                    "Isolated VBMeta digest differs from the trusted attested boot hash.",
                    DomainCopyText.Message(TeeValueCopyKey.VAL_ISOLATED_TRUSTED_MISMATCH))
            }
            if (left == null) {
                return IsolatedVbmetaObservation(IsolatedVbmetaState.UNAVAILABLE,
                    if (attested != null) "Isolated digest matched attestation; main process digest unavailable."
                    else "Main process digest unavailable; no trusted comparison.",
                    DomainCopyText.Message(
                        if (attested != null) TeeValueCopyKey.VAL_ISOLATED_MAIN_UNAVAILABLE_TRUSTED
                        else TeeValueCopyKey.VAL_ISOLATED_MAIN_UNAVAILABLE,
                    ))
            }
            if (left != right) {
                return IsolatedVbmetaObservation(IsolatedVbmetaState.MISMATCH,
                    "Main and isolated process reported different valid VBMeta digests.",
                    DomainCopyText.Message(TeeValueCopyKey.VAL_ISOLATED_PROCESS_MISMATCH))
            }
            if (right.all { it == '0' }) {
                return IsolatedVbmetaObservation(IsolatedVbmetaState.UNAVAILABLE,
                    "Both process digests are all zero; authenticity not established.",
                    DomainCopyText.Message(TeeValueCopyKey.VAL_ISOLATED_ALL_ZERO))
            }
            return IsolatedVbmetaObservation(IsolatedVbmetaState.MATCH,
                if (attested != null) "Both process digests matched the trusted attested boot hash."
                else "Main and isolated process digests matched.",
                DomainCopyText.Message(
                    if (attested != null) TeeValueCopyKey.VAL_ISOLATED_TRUSTED_MATCH
                    else TeeValueCopyKey.VAL_ISOLATED_MATCH,
                ))
        }
    }
}
