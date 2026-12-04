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

import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.features.tee.data.verification.crl.RevokedCertificateEvidenceKind

import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceSection
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceSectionKind
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceTopic
import com.eltavine.duckdetector.features.tee.domain.TeePatchState
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel

internal fun buildSections(
    artifacts: TeeScanArtifacts,
    patchState: TeePatchState,
    policyHardIndicators: List<TeeEvidenceItem>,
    policySoftIndicators: List<TeeEvidenceItem>,
    supplementaryIndicators: List<TeeEvidenceItem>,
): List<TeeEvidenceSection> {
    return listOf(
        TeeEvidenceSection(
            kind = TeeEvidenceSectionKind.TRUST,
            items = trustItems(artifacts),
        ),
        TeeEvidenceSection(
            kind = TeeEvidenceSectionKind.ATTESTATION,
            items = attestationItems(artifacts),
        ),
        TeeEvidenceSection(
            kind = TeeEvidenceSectionKind.CHECKS,
            items = checkItems(artifacts, policyHardIndicators, policySoftIndicators, supplementaryIndicators),
        ),
    )
}

private fun trustItems(artifacts: TeeScanArtifacts): List<TeeEvidenceItem> = buildList {
    add(
        fact(
            "Local chain",
            certificatePathValue(artifacts),
            localTrustChainLevel(artifacts)
        )
    )
    certificatePaths(artifacts).forEach { (label, result) ->
        val certificates = if (label == "Main") artifacts.snapshot.rawCertificates else artifacts.strongBox.rawCertificates
        val certificateDetails = certificateDetails(certificates)
        val pem = certificateChainPem(certificates)
        val crl = if (label == "Main") artifacts.mainCrl else artifacts.strongBox.crl
        val revoked = crl?.hasHardRevocation == true
        val verified = result.verified && !hasLocalTrustReviewSignals(result.trust) &&
            !revoked && (label != "Main" || mainCertificatePathVerified(artifacts))
        val detail = if (revoked) {
            "The certificate chain was rejected by known revocation data."
        } else result.detail
        val level = when {
            label == "StrongBox" && strongBoxCertificatePathUnavailable(artifacts) && !revoked -> TeeSignalLevel.INFO
            verified -> TeeSignalLevel.PASS
            result.unsupportedIssuer && !revoked && !hasLocalTrustReviewSignals(result.trust) ->
                if (result.observationOnly) TeeSignalLevel.INFO else TeeSignalLevel.WARN
            else -> TeeSignalLevel.FAIL
        }
        // Display the same root/issuer pair and role on every collected path, including
        // successful validation. The displayed role never changes the validation result.
        val diagnostic = buildString {
            append(detail)
            append("\n\nRoot SPKI (SHA-256):\n")
            append(result.trust.rootFingerprint ?: "Unavailable")
            append("\nIssuer SPKI (SHA-256):\n")
            append(result.issuerSpkiSha256 ?: "Unavailable")
            append("\nIssuer profile: ")
            append(when {
                result.issuerKind != null -> result.issuerKind.name
                result.observationOnly -> "Observation only (unverified)"
                result.issuerSpkiSha256 != null -> "Unconfirmed"
                else -> "Not evaluated"
            })
            append("\nChain length: ${result.trust.chainLength}")
            append("\nCRL: ")
            append(when {
                crl == null || result.collectionUnavailable -> "Unavailable"
                revoked -> "${crl.revokedCertificates.count { it.evidenceKind == RevokedCertificateEvidenceKind.STANDARD_REVOCATION }} revoked"
                else -> "No hard revocation match (${crl.networkState.mode.name})"
            })
        }
        val copyText = buildString {
            append("Certificate Path: $label\n\n")
            append(diagnostic)
            if (certificateDetails.isNotEmpty()) append("\n\n$certificateDetails")
            if (pem.isNotEmpty()) append("\n\nCertificate Chain PEM:\n$pem")
        }
        add(fact("$label certificate chain", diagnostic, level, hiddenCopyText = copyText,
            topic = TeeEvidenceTopic.CERTIFICATE_PATH))
    }
    add(
        fact(
            "Trust root",
            trustRootLabel(artifacts.trust.trustRoot),
            trustLevel(artifacts),
            topic = TeeEvidenceTopic.TRUST_ROOT,
        )
    )
    add(
        fact(
            "Chain layout",
            chainLayoutValue(artifacts),
            chainLayoutLevel(artifacts)
        )
    )
    certificateValidityFact(artifacts.trust)?.let(::add)
    if (artifacts.strongBox.requested) {
        certificateValidityFact(artifacts.strongBox.chainValidation.trust, "StrongBox certificate validity")?.let(::add)
    }
    add(fact("RKP", rkpValue(artifacts), rkpDisplayLevel(artifacts), topic = TeeEvidenceTopic.RKP))
    if (artifacts.rkp.provisioned) {
        add(fact(
            "RKP build metadata",
            rkpBuildMetadataValue(artifacts.rkp),
            TeeSignalLevel.INFO,
            topic = TeeEvidenceTopic.RKP,
        ))
    }
    add(fact("CRL", crlValue(artifacts), crlSignalLevel(artifacts), topic = TeeEvidenceTopic.CRL))
    add(
        fact(
            "Root fingerprint",
            shortFingerprint(artifacts.trust.rootFingerprint),
            TeeSignalLevel.INFO
        )
    )
}

private fun certificateValidityFact(
    trust: CertificateTrustResult,
    title: String = "Certificate validity",
): TeeEvidenceItem? {
    val enforced = trust.enforcedValidityIssues
    val exempt = trust.exemptLegacyFactoryExpiries
    if (enforced.isEmpty() && exempt.isEmpty()) {
        return null
    }
    return if (enforced.isNotEmpty()) {
        val parts = buildList {
            add(enforced.joinToString(separator = " ") { it.summary })
            if (exempt.isNotEmpty()) {
                val slots = exempt.joinToString(separator = ", ") { "Cert ${it.certificateIndex + 1}" }
                add("Expired legacy Google factory certificate(s) ($slots); trusted unless revoked.")
            }
        }
        fact(title, parts.joinToString(separator = " "), TeeSignalLevel.WARN)
    } else {
        val slots = exempt.joinToString(separator = ", ") { "Cert ${it.certificateIndex + 1}" }
        fact(
            title,
            "Expired legacy Google factory certificate(s) ($slots); still trusted per Google policy unless revoked.",
            TeeSignalLevel.INFO,
        )
    }
}

private fun attestationItems(artifacts: TeeScanArtifacts): List<TeeEvidenceItem> = buildList {
    add(
        fact(
            "Tier",
            tierValue(artifacts),
            tierLevel(effectiveTier(artifacts))
        )
    )
    add(fact("Versions", versionsValue(artifacts.snapshot), TeeSignalLevel.INFO))
    add(
        fact(
            "Challenge",
            challengeValue(artifacts.snapshot),
            challengeLevel(artifacts.snapshot)
        )
    )
    add(
        fact(
            "Verified boot",
            verifiedBootValue(artifacts.snapshot),
            verifiedBootLevel(artifacts.snapshot),
            topic = TeeEvidenceTopic.VERIFIED_BOOT,
        )
    )
    add(
        fact(
            "Boot consistency",
            bootConsistencyValue(artifacts),
            bootSignalLevel(artifacts),
            topic = TeeEvidenceTopic.BOOT_CONSISTENCY,
        )
    )
    add(
        fact(
            "Device IDs",
            deviceInfoValue(artifacts.snapshot),
            deviceInfoLevel(artifacts.snapshot),
            topic = TeeEvidenceTopic.DEVICE_IDS,
        )
    )
    add(
        fact(
            "Key properties",
            keyPropertiesValue(artifacts.snapshot),
            TeeSignalLevel.INFO
        )
    )
    add(fact("User auth", authStateValue(artifacts.snapshot), TeeSignalLevel.INFO, topic = TeeEvidenceTopic.USER_AUTH))
    add(
        fact(
            "Application",
            applicationInfoValue(artifacts.snapshot),
            TeeSignalLevel.INFO,
            topic = TeeEvidenceTopic.APPLICATION,
        )
    )
}
