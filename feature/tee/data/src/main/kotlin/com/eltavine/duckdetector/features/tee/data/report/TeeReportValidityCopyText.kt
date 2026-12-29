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

import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityIssue
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityPolicyStatus
import com.eltavine.duckdetector.features.tee.data.verification.certificate.SystemAttestationChainResult
import com.eltavine.duckdetector.features.tee.data.verification.crl.CrlStatusResult
import com.eltavine.duckdetector.features.tee.data.verification.crl.RevokedCertificateEvidenceKind
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValuePluralCopyKey

/** Typed copy for one certificate-validity issue; policy status selects the canonical sentence. */
internal fun certificateValidityIssueCopy(issue: CertificateValidityIssue): TeeText {
    val certificateNumber = countArg(issue.certificateIndex + 1)
    return if (issue.policyStatus == CertificateValidityPolicyStatus.EXEMPT_LEGACY_FACTORY_EXPIRY) {
        copyMessage(TeeIndicatorCopyKey.IND_CERT_EXPIRED_LEGACY_BODY, certificateNumber)
    } else {
        copyMessage(
            TeeIndicatorCopyKey.IND_CERT_VALIDITY_ISSUE_BODY,
            certificateNumber,
            rawArg(issue.failureName),
        )
    }
}

/** Typed copy for the consolidated certificate-validity evidence row, or null when clean. */
internal fun certificateValidityDetailCopy(trust: CertificateTrustResult): TeeText? {
    val enforced = trust.enforcedValidityIssues
    val exempt = trust.exemptLegacyFactoryExpiries
    if (enforced.isEmpty() && exempt.isEmpty()) return null
    val exemptSentence = exempt.takeIf { it.isNotEmpty() }?.let { issues ->
        val slots = issues.map { issue ->
            copyMessage(TeeValueCopyKey.VAL_CERT_SLOT, countArg(issue.certificateIndex + 1))
        }
        val slotList = joinWith(TeeValueCopyKey.VAL_LIST_COMMA_SPACE_PAIR, slots)
        copyMessage(
            if (enforced.isNotEmpty()) {
                TeeIndicatorCopyKey.IND_LEGACY_FACTORY_EXPIRED_TRUSTED_BODY
            } else {
                TeeIndicatorCopyKey.IND_LEGACY_FACTORY_STILL_TRUSTED_BODY
            },
            nested(slotList),
        )
    }
    if (enforced.isEmpty()) return exemptSentence
    val parts = enforced.map(::certificateValidityIssueCopy) + listOfNotNull(exemptSentence)
    return joinWith(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, parts)
}

/**
 * Typed counterpart of the certificate-path diagnostic block. Fingerprints, issuer kind names and
 * CRL mode names stay literal; generated sentences select keys from structured result state.
 */
internal fun certificatePathDiagnosticCopy(
    result: SystemAttestationChainResult,
    revoked: Boolean,
    crl: CrlStatusResult?,
): TeeText {
    val detail = if (revoked) {
        copyMessage(TeeIndicatorCopyKey.IND_CERT_REVOKED_DETAIL)
    } else {
        result.detailCopy ?: rawBody(result.detail)
    }
    val root = result.trust.rootFingerprint?.let(::rawBody)
        ?: copyMessage(TeeValueCopyKey.VAL_UNAVAILABLE)
    val issuer = result.issuerSpkiSha256?.let(::rawBody)
        ?: copyMessage(TeeValueCopyKey.VAL_UNAVAILABLE)
    val profile = result.issuerKind?.let { rawBody(it.name) } ?: copyMessage(
        when {
            result.observationOnly -> TeeValueCopyKey.VAL_CERT_ISSUER_OBSERVATION_ONLY
            result.issuerSpkiSha256 != null -> TeeValueCopyKey.VAL_CERT_ISSUER_UNCONFIRMED
            else -> TeeValueCopyKey.VAL_CERT_ISSUER_NOT_EVALUATED
        },
    )
    val crlCopy = when {
        crl == null || result.collectionUnavailable -> copyMessage(TeeValueCopyKey.VAL_UNAVAILABLE)
        revoked -> {
            val count = crl.revokedCertificates.count {
                it.evidenceKind == RevokedCertificateEvidenceKind.STANDARD_REVOCATION
            }
            countedPlural(TeeValuePluralCopyKey.VAL_CRL_REVOKED_COUNT, count)
        }
        else -> copyMessage(TeeValueCopyKey.VAL_CERT_CRL_CLEAN, rawArg(crl.networkState.mode.name))
    }
    return copyMessage(
        TeeValueCopyKey.VAL_CERT_DIAGNOSTIC,
        nested(detail),
        nested(root),
        nested(issuer),
        nested(profile),
        countArg(result.trust.chainLength),
        nested(crlCopy),
    )
}
