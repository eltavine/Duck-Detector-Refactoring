package com.eltavine.duckdetector.features.tee.data.verification.certificate

import com.eltavine.duckdetector.capability.attestation.data.AttestationSnapshot
import com.eltavine.duckdetector.capability.attestation.data.CertificateAuthorityIssueKind
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustAnalyzer
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidationStatus
import com.eltavine.duckdetector.core.evidence.FailureName
import java.security.MessageDigest

/** Issuance authorization only; certificate validity and revocation are evaluated independently. */
data class SystemAttestationChainResult(
    val trust: CertificateTrustResult = CertificateTrustResult(),
    val structure: ChainStructureResult = ChainStructureResult(detail = "Chain structure was unavailable."),
    val status: CertificateValidationStatus = CertificateValidationStatus.INCONCLUSIVE,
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
            if (trust.signatureStatus == CertificateValidationStatus.INVALID) issues += "Certificate signatures did not verify locally."
            issues += trust.issuerMismatches
            if (issues.isNotEmpty()) return SystemAttestationChainResult(trust, structure,
                CertificateValidationStatus.INVALID, issues, issues.joinToString(" "))
            if (trust.signatureStatus == CertificateValidationStatus.INCONCLUSIVE) {
                return SystemAttestationChainResult(trust, structure,
                    detail = "Certificate signature verification was unavailable or incomplete.")
            }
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
            val status = when {
                issues.isNotEmpty() -> CertificateValidationStatus.INVALID
                snapshot.errorMessage != null ||
                    trust.authorization.status == CertificateValidationStatus.INCONCLUSIVE ||
                    trust.authorization.unavailableReasons.isNotEmpty() -> CertificateValidationStatus.INCONCLUSIVE
                else -> CertificateValidationStatus.VERIFIED
            }
            return SystemAttestationChainResult(
                trust = trust,
                structure = structure,
                status = status,
                issues = issues,
                detail = when (status) {
                    CertificateValidationStatus.INVALID -> issues.joinToString(" ")
                    CertificateValidationStatus.INCONCLUSIVE -> snapshot.errorMessage?.let {
                        "Target attestation could not be evaluated: $it"
                    } ?: trust.authorization.detail
                    CertificateValidationStatus.VERIFIED ->
                        "Authenticated ${profile.kind} issuance authorization was verified." +
                            if (compatibleIssues.isNotEmpty()) " Historical factory AK constraint encoding was accepted for direct target signing." else ""
                },
                issuerKind = issuerKind,
            )
        } catch (failure: Exception) {
            return SystemAttestationChainResult(trust, structure,
                detail = "System attestation chain validation was unavailable: ${FailureName.of(failure)}.",
                issuerKind = issuerKind)
        }
    }
}
