package com.eltavine.duckdetector.features.tee.data.verification.certificate

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.attestation.data.AttestationSnapshot
import com.eltavine.duckdetector.capability.attestation.data.CertificateAuthorityIssueKind
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustAnalyzer
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustResult
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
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
    val issuerSpkiSha256: String? = null,
    val unsupportedIssuer: Boolean = false,
    val observationOnly: Boolean = false,
    val collectionUnavailable: Boolean = false,
    /** Typed visible counterpart of [detail] for generated sentences; raw issue text stays null. */
    val detailCopy: TeeText? = null,
)

/** For fresh system-signer requests only, never for a caller-selected ATTEST_KEY. */
internal class SystemAttestationChainVerifier(
    private val trustAnalyzer: CertificateTrustAnalyzer,
    private val structureAnalyzer: ChainStructureAnalyzer = ChainStructureAnalyzer(),
    private val profiles: List<AttestationIssuerProfile> = AttestationIssuerProfiles.known,
    private val observations: Set<Pair<String, String>> = AttestationIssuerProfiles.observations,
) {
    fun inspect(snapshot: AttestationSnapshot): SystemAttestationChainResult {
        val chain = snapshot.rawCertificates
        if (chain.isEmpty()) {
            val empty = chainMessage(TeeIndicatorCopyKey.IND_CHAIN_COLLECTION_EMPTY)
            val detailCopy = snapshot.errorMessage?.let {
                chainSpace(
                    empty,
                    chainMessage(TeeIndicatorCopyKey.IND_CHAIN_COLLECTION_ERROR_SUFFIX, DomainCopyArg.Literal(it)),
                )
            } ?: empty
            return SystemAttestationChainResult(
                detail = "No certificate chain was collected; signature verification was not performed." +
                    (snapshot.errorMessage?.let { " Collection error: $it" } ?: ""),
                collectionUnavailable = true,
                detailCopy = detailCopy,
            )
        }
        var trust = CertificateTrustResult()
        var structure = ChainStructureResult(detail = "Chain structure was unavailable.")
        var issuerKind: AttestationIssuerKind? = null
        var issuerHash: String? = null
        try {
            trust = trustAnalyzer.inspect(chain)
            structure = structureAnalyzer.inspect(chain)
            val issues = mutableListOf<String>()
            if (!trust.chainSignatureValid) issues += "Certificate signatures could not be verified locally."
            issues += trust.issuerMismatches
            if (issues.isNotEmpty()) return SystemAttestationChainResult(trust, structure,
                false, issues, issues.joinToString(" "))
            if (chain.size < 3 || !trust.googleRootMatched) return SystemAttestationChainResult(trust, structure,
                detail = "No authenticated, supported Google issuance prefix was available.",
                detailCopy = chainMessage(TeeIndicatorCopyKey.IND_CHAIN_NO_SUPPORTED_PREFIX))

            issuerHash = MessageDigest.getInstance("SHA-256")
                .digest(chain[chain.lastIndex - 1].publicKey.encoded)
                .joinToString("") { "%02x".format(it) }
            val profile = profiles.firstOrNull {
                it.rootSpkiSha256 == trust.rootFingerprint && it.issuerSpkiSha256 == issuerHash
            }
            issuerKind = profile?.kind

            // Issuer roles are authenticated first: a factory AK cannot change roles by minting .30.
            if (profile != null) {
                val expectedLength = if (profile.kind == AttestationIssuerKind.FACTORY) 4 else 5
                if (chain.size != expectedLength) {
                    issues += "The authenticated ${profile.kind} issuance profile expected AK-to-target signing without extra intermediate CAs."
                }
            } else if (chain.size !in 4..5) {
                issues += "The system attestation chain had an unexpected length."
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
            val legacyAkRole = profile?.kind == AttestationIssuerKind.FACTORY && issues.isEmpty()
            // An unknown legacy prefix cannot establish a Factory role. These two historical
            // AK encodings alone are not proof of tampering either; never grant verification.
            val possibleLegacyAk = profile == null && trust.legacyFactoryChain &&
                chain.size == 4 && issues.isEmpty()
            val (compatibleIssues, authorityIssues) = trust.authorization.issues.partition { issue ->
                (legacyAkRole || possibleLegacyAk) && issue.certificateIndex == 1 &&
                    (issue.kind == CertificateAuthorityIssueKind.NOT_CA ||
                        issue.kind == CertificateAuthorityIssueKind.CERT_SIGN_FORBIDDEN)
            }
            issues += authorityIssues.map { it.summary }
            snapshot.errorMessage?.let { issues += "Target attestation could not be evaluated: $it" }
            issues += trust.authorization.unavailableReasons
            if (!trust.authorization.verified && trust.authorization.issues.isEmpty() &&
                trust.authorization.unavailableReasons.isEmpty()) issues += trust.authorization.detail
            val unsupportedIssuer = profile == null && issues.isEmpty()
            val observationOnly = unsupportedIssuer && (trust.rootFingerprint to issuerHash) in observations
            val detailCopy = when {
                issues.isNotEmpty() -> null
                observationOnly -> chainMessage(TeeIndicatorCopyKey.IND_CHAIN_OBSERVATION_ONLY)
                unsupportedIssuer -> chainMessage(TeeIndicatorCopyKey.IND_CHAIN_UNSUPPORTED_ISSUER)
                else -> {
                    val verified = chainMessage(
                        TeeIndicatorCopyKey.IND_CHAIN_VERIFIED,
                        DomainCopyArg.Literal(profile?.kind.toString()),
                    )
                    if (compatibleIssues.isNotEmpty()) {
                        chainSpace(verified, chainMessage(TeeIndicatorCopyKey.IND_CHAIN_HISTORICAL_SUFFIX))
                    } else {
                        verified
                    }
                }
            }
            return SystemAttestationChainResult(
                trust = trust,
                structure = structure,
                verified = profile != null && issues.isEmpty(),
                issues = issues,
                detail = when {
                    issues.isNotEmpty() -> issues.joinToString(" ")
                    observationOnly -> "The authenticated issuer is recorded as observation only; issuance authorization remains unverified."
                    unsupportedIssuer -> "The authenticated issuer had no supported attestation issuance profile; issuance authorization remains unverified."
                    else -> "Authenticated ${profile?.kind} issuance authorization was verified." +
                        if (compatibleIssues.isNotEmpty()) " Historical factory AK constraint encoding was accepted for direct target signing." else ""
                },
                issuerKind = issuerKind,
                issuerSpkiSha256 = issuerHash,
                unsupportedIssuer = unsupportedIssuer,
                observationOnly = observationOnly,
                detailCopy = detailCopy,
            )
        } catch (failure: Exception) {
            return SystemAttestationChainResult(trust, structure,
                detail = "System attestation chain validation was unavailable: ${PlatformFailureName.of(failure)}.",
                issuerKind = issuerKind, issuerSpkiSha256 = issuerHash,
                detailCopy = chainMessage(
                    TeeIndicatorCopyKey.IND_CHAIN_VALIDATION_UNAVAILABLE,
                    DomainCopyArg.Literal(PlatformFailureName.of(failure)),
                ))
        }
    }
}

private fun chainMessage(key: TeeCopyKey, vararg args: TeeTextArg): TeeText =
    DomainCopyText.Message(key, args.toList())

private fun chainSpace(left: TeeText, right: TeeText): TeeText = DomainCopyText.Message(
    TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
    listOf(DomainCopyArg.Nested(left), DomainCopyArg.Nested(right)),
)
