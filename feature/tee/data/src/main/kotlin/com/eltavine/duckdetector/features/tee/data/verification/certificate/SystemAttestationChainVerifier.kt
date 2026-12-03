package com.eltavine.duckdetector.features.tee.data.verification.certificate

import com.eltavine.duckdetector.capability.attestation.data.AttestationSnapshot
import com.eltavine.duckdetector.capability.attestation.data.CertificateAuthorityIssueKind
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustAnalyzer
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.core.platform.PlatformFailureName
import java.security.MessageDigest

/** Complete local chain validation; known revocations are additionally enforced by the report. */
data class SystemAttestationChainResult(
    val trust: CertificateTrustResult = CertificateTrustResult(),
    val structure: ChainStructureResult = ChainStructureResult(detail = "Chain structure was unavailable."),
    val verified: Boolean = false,
    val issues: List<String> = emptyList(),
    val detail: String = "System attestation issuance roles were not evaluated.",
    val issuerKind: AttestationIssuerKind? = null,
)

/** For fresh system-signer requests only, never for a caller-selected ATTEST_KEY. */
internal class SystemAttestationChainVerifier(
    private val trustAnalyzer: CertificateTrustAnalyzer,
    private val structureAnalyzer: ChainStructureAnalyzer = ChainStructureAnalyzer(),
    private val profiles: List<AttestationIssuerProfile> = AttestationIssuerProfiles.known,
) {
    fun inspect(snapshot: AttestationSnapshot): SystemAttestationChainResult {
        val chain = snapshot.rawCertificates
        var trust = CertificateTrustResult()
        var structure = ChainStructureResult(detail = "Chain structure was unavailable.")
        var issuerKind: AttestationIssuerKind? = null
        try {
            trust = trustAnalyzer.inspect(chain)
            structure = structureAnalyzer.inspect(chain)
            val issues = mutableListOf<String>()
            if (!trust.chainSignatureValid) issues += "Certificate signatures could not be verified locally."
            issues += trust.issuerMismatches
            if (issues.isNotEmpty()) return SystemAttestationChainResult(trust, structure,
                false, issues, issues.joinToString(" "))
            if (chain.size < 3 || !trust.googleRootMatched) return SystemAttestationChainResult(trust, structure,
                detail = "No authenticated, supported Google issuance prefix was available.")

            val issuerHash = MessageDigest.getInstance("SHA-256")
                .digest(chain[chain.lastIndex - 1].publicKey.encoded)
                .joinToString("") { "%02x".format(it) }
            val profile = profiles.firstOrNull {
                it.rootSpkiSha256 == trust.rootFingerprint && it.issuerSpkiSha256 == issuerHash
            } ?: return SystemAttestationChainResult(trust, structure,
                detail = "The authenticated issuer had no supported attestation issuance profile.")
            issuerKind = profile.kind

            // Issuer roles are authenticated first: a factory AK cannot change roles by minting .30.
            val expectedLength = if (profile.kind == AttestationIssuerKind.FACTORY) 4 else 5
            if (chain.size != expectedLength) {
                issues += "The authenticated ${profile.kind} issuance profile expected AK-to-target signing without extra intermediate CAs."
            }
            issues += trust.enforcedValidityIssues.map { it.summary }
            // Android guidance trusts the root-side first .17; a fresh default request must bind it
            // to its target, not to a newly attested signer further up the chain.
            if (structure.trustedAttestationIndex != 0) {
                issues += "The root-side first attestation extension did not certify the requested target certificate."
            }
            if (structure.provisioningIndex != null && structure.provisioningIndex != 1) {
                issues += "Provisioning info was not directly above the trusted target attestation."
            }
            if (structure.trustedAttestationIndex == 0 && snapshot.errorMessage == null && !snapshot.challengeVerified) {
                issues += "The target attestation challenge did not match the local request."
            }
            // Android's verifier accepts historical factory AKs with non-PKIX BC/KU encoding.
            // This authorizes direct AK-to-target signing only, never an extra CA below the AK.
            val legacyAkRole = profile.kind == AttestationIssuerKind.FACTORY && issues.isEmpty()
            val (compatibleIssues, authorityIssues) = trust.authorization.issues.partition { issue ->
                legacyAkRole && issue.certificateIndex == 1 &&
                    (issue.kind == CertificateAuthorityIssueKind.NOT_CA ||
                        issue.kind == CertificateAuthorityIssueKind.CERT_SIGN_FORBIDDEN)
            }
            issues += authorityIssues.map { it.summary }
            snapshot.errorMessage?.let { issues += "Target attestation could not be evaluated: $it" }
            issues += trust.authorization.unavailableReasons
            if (!trust.authorization.verified && trust.authorization.issues.isEmpty() &&
                trust.authorization.unavailableReasons.isEmpty()) issues += trust.authorization.detail
            return SystemAttestationChainResult(
                trust = trust,
                structure = structure,
                verified = issues.isEmpty(),
                issues = issues,
                detail = if (issues.isNotEmpty()) issues.joinToString(" ") else
                        "Authenticated ${profile.kind} issuance authorization was verified." +
                            if (compatibleIssues.isNotEmpty()) " Historical factory AK constraint encoding was accepted for direct target signing." else "",
                issuerKind = issuerKind,
            )
        } catch (failure: Exception) {
            return SystemAttestationChainResult(trust, structure,
                detail = "System attestation chain validation was unavailable: ${PlatformFailureName.of(failure)}.",
                issuerKind = issuerKind)
        }
    }
}
