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

package com.eltavine.duckdetector.features.bootloader.data.repository

import com.eltavine.duckdetector.capability.attestation.data.AttestationSnapshot
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityIssue
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidityPolicyStatus
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyArg
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyId
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyText
import com.eltavine.duckdetector.features.bootloader.domain.bootloaderCopy
import com.eltavine.duckdetector.features.bootloader.domain.joinBootloaderCopyLines
import com.eltavine.duckdetector.features.bootloader.domain.rawCopyArg
import com.eltavine.duckdetector.features.bootloader.domain.joinBootloaderCopySpaces
import com.eltavine.duckdetector.features.bootloader.domain.trustRootCopyArg

private val ISSUER_MISMATCH = Regex(
    "Certificate (\\d+) issuer does not match certificate (\\d+) subject\\.",
)

internal fun lockStateDetailCopy(
    attestation: AttestationSnapshot,
    propertyContext: BootloaderPropertyContext,
): BootloaderCopyText {
    val rootLocked = attestation.rootOfTrust?.deviceLocked
    return when {
        rootLocked != null -> bootloaderCopy(BootloaderCopyId.DETAIL_LOCK_ROOT)
        propertyContext.lockEvidence.isNotEmpty() -> bootloaderCopy(
            BootloaderCopyId.DETAIL_LOCK_PROPERTIES,
            rawCopyArg(propertyContext.lockEvidence.joinToString()),
        )
        else -> bootloaderCopy(BootloaderCopyId.DETAIL_LOCK_NONE)
    }
}

private fun issuerMismatchCopy(summary: String): BootloaderCopyText? {
    val match = ISSUER_MISMATCH.matchEntire(summary) ?: return null
    return bootloaderCopy(
        BootloaderCopyId.DETAIL_ISSUER_MISMATCH,
        rawCopyArg(match.groupValues[1]),
        rawCopyArg(match.groupValues[2]),
    )
}

private fun validityIssueCopy(issue: CertificateValidityIssue): BootloaderCopyText {
    val index = rawCopyArg((issue.certificateIndex + 1).toString())
    return if (issue.policyStatus == CertificateValidityPolicyStatus.EXEMPT_LEGACY_FACTORY_EXPIRY) {
        bootloaderCopy(BootloaderCopyId.DETAIL_VALIDITY_EXPIRED_LEGACY, index)
    } else {
        bootloaderCopy(
            BootloaderCopyId.DETAIL_VALIDITY_ENFORCED,
            index,
            rawCopyArg(issue.failureName),
        )
    }
}

private fun trustTailCopies(trust: CertificateTrustResult): List<BootloaderCopyText>? {
    val mismatches = trust.issuerMismatches.map { line ->
        issuerMismatchCopy(line) ?: return null
    }
    return mismatches + trust.validityIssues.map(::validityIssueCopy)
}

internal fun trustRootDetailCopy(trust: CertificateTrustResult): BootloaderCopyText? {
    val tail = trustTailCopies(trust) ?: return null
    val parts = buildList {
        add(
            bootloaderCopy(
                BootloaderCopyId.DETAIL_TRUST_CHAIN,
                rawCopyArg(trust.chainLength.toString()),
                trustRootCopyArg(trust.trustRoot),
            ),
        )
        trust.rootFingerprint?.let { fingerprint ->
            add(
                bootloaderCopy(
                    BootloaderCopyId.DETAIL_TRUST_FINGERPRINT,
                    rawCopyArg(fingerprint),
                ),
            )
        }
        addAll(tail)
    }
    return joinBootloaderCopyLines(parts)
}

internal fun chainDetailCopy(trust: CertificateTrustResult): BootloaderCopyText? {
    val tail = trustTailCopies(trust) ?: return null
    val headParts = buildList {
        add(
            bootloaderCopy(
                BootloaderCopyId.DETAIL_CHAIN_SIGNATURES,
                rawCopyArg(trust.chainSignatureValid.toString()),
            ),
        )
        if (trust.googleRootMatched) {
            add(bootloaderCopy(BootloaderCopyId.DETAIL_CHAIN_GOOGLE_ROOT))
        }
    }
    val head = joinBootloaderCopySpaces(headParts)!!
    return joinBootloaderCopyLines(listOf(head) + tail)
}

internal fun attestationTierDetailCopy(trust: CertificateTrustResult, challengeVerified: Boolean): BootloaderCopyText {
    val base = bootloaderCopy(
        BootloaderCopyId.DETAIL_ATTESTATION_TIER_LENGTH,
        rawCopyArg(trust.chainLength.toString()),
    )
    val parts = buildList {
        add(base)
        if (challengeVerified) {
            add(bootloaderCopy(BootloaderCopyId.DETAIL_ATTESTATION_TIER_CHALLENGE))
        }
    }
    return joinBootloaderCopySpaces(parts)!!
}
