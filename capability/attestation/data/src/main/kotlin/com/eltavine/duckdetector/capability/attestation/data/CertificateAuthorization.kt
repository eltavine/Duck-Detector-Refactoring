package com.eltavine.duckdetector.capability.attestation.data

import com.eltavine.duckdetector.core.evidence.FailureName
import java.security.cert.X509Certificate

public enum class CertificateValidationStatus {
    VERIFIED,
    INVALID,
    INCONCLUSIVE,
}

public enum class CertificateAuthorityIssueKind {
    NOT_CA,
    CERT_SIGN_FORBIDDEN,
    PATH_LENGTH_EXCEEDED,
}

public data class CertificateAuthorityIssue(
    val certificateIndex: Int,
    val kind: CertificateAuthorityIssueKind,
    val summary: String,
)

/** Raw RFC 5280 diagnostics; Android system-request issuance policy is evaluated separately. */
public data class CertificateAuthorizationResult(
    val status: CertificateValidationStatus = CertificateValidationStatus.INCONCLUSIVE,
    val issues: List<CertificateAuthorityIssue> = emptyList(),
    val detail: String = "CA authorization was not evaluated.",
    val unavailableReasons: List<String> = emptyList(),
)

internal fun inspectCertificateAuthorities(chain: List<X509Certificate>): CertificateAuthorizationResult {
    if (chain.size < 2) return CertificateAuthorizationResult(detail = "The issuer path was unavailable.")
    val issues = mutableListOf<CertificateAuthorityIssue>()
    val unavailable = mutableListOf<String>()
    var nonSelfIssuedCaBelow = 0
    // RFC 5280 6.1: the target and trust anchor are outside the intermediate CA count.
    for (index in 1 until chain.lastIndex) {
        val issuer = chain[index]
        try {
            val pathLength = issuer.basicConstraints
            if (pathLength < 0) {
                if (issuer.getExtensionValue("2.5.29.19") == null) {
                    // Older Android chains need profile-specific evidence before rejecting missing BC.
                    unavailable += "Certificate ${index + 1} had no BasicConstraints extension."
                } else {
                    issues += CertificateAuthorityIssue(index, CertificateAuthorityIssueKind.NOT_CA,
                        "Certificate ${index + 1} signed a certificate without CA authorization.")
                }
            } else {
                if (nonSelfIssuedCaBelow > pathLength) {
                    issues += CertificateAuthorityIssue(index, CertificateAuthorityIssueKind.PATH_LENGTH_EXCEEDED,
                        "Certificate ${index + 1} allowed $pathLength intermediate CAs, but $nonSelfIssuedCaBelow followed it.")
                }
            }
            val keyUsage = issuer.keyUsage
            if (keyUsage != null && keyUsage.getOrNull(5) != true) {
                issues += CertificateAuthorityIssue(index, CertificateAuthorityIssueKind.CERT_SIGN_FORBIDDEN,
                    "Certificate ${index + 1} key usage prohibited certificate signing.")
            }
            if (issuer.subjectX500Principal != issuer.issuerX500Principal) nonSelfIssuedCaBelow++
        } catch (failure: Exception) {
            unavailable += "Certificate ${index + 1} CA constraints were unavailable: ${FailureName.of(failure)}."
        }
    }
    return CertificateAuthorizationResult(
        status = when {
            issues.isNotEmpty() -> CertificateValidationStatus.INVALID
            unavailable.isNotEmpty() -> CertificateValidationStatus.INCONCLUSIVE
            else -> CertificateValidationStatus.VERIFIED
        },
        issues = issues,
        detail = (issues.map { it.summary } + unavailable).joinToString(" ")
            .ifEmpty { "Intermediate CA authorization constraints were satisfied." },
        unavailableReasons = unavailable,
    )
}
