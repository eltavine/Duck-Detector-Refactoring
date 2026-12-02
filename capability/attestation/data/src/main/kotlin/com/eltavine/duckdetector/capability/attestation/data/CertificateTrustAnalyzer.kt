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

package com.eltavine.duckdetector.capability.attestation.data

import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.core.evidence.FailureName
import java.security.InvalidKeyException
import java.security.SignatureException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils

public class CertificateTrustAnalyzer(
    private val googleRoots: AttestationRootMatcher,
    private val nowProvider: () -> Date = { Date() },
) {

    public fun inspect(chain: List<X509Certificate>): CertificateTrustResult {
        if (chain.isEmpty()) {
            return CertificateTrustResult()
        }
        val root = chain.last()
        val signatureStatus = verifyChainSignatures(chain)
        val chainSignatureValid = signatureStatus == CertificateValidationStatus.VERIFIED
        val rootFingerprint = root.publicKey.encoded.sha256()
        val googleRootMatched = googleRoots.matches(root)
        val issuerMismatches = chain.zipWithNext().mapIndexedNotNull { index, (current, next) ->
            if (current.issuerX500Principal == next.subjectX500Principal) {
                null
            } else {
                "Certificate ${index + 1} issuer does not match certificate ${index + 2} subject."
            }
        }
        val rkpIndicatorsPresent = hasRkpIndicators(chain)
        // Per Android Key Attestation guidance (security-key-attestation#expired_factory_keys) and
        // Google's android/keyattestation KeyAttestationCertPathValidator, factory-provisioned
        // chains terminating at Google's legacy RSA root (SERIALNUMBER=f92009e853b6b045) remain
        // trustworthy past expiry unless revoked on CRL, whereas RKP chains must strictly enforce
        // validity periods—even historical RKP chains anchored under the same RSA root via Droid CA2.
        val legacyFactoryChain = chain.size >= MIN_ATTESTATION_CHAIN_LENGTH &&
            googleRootMatched &&
            chainSignatureValid &&
            issuerMismatches.isEmpty() &&
            !rkpIndicatorsPresent &&
            isLegacyGoogleFactoryRoot(root)
        val now = nowProvider()
        val validityIssues = chain.mapIndexedNotNull { index, cert ->
            inspectCertificateValidity(
                index = index,
                cert = cert,
                now = now,
                legacyFactoryChain = legacyFactoryChain,
            )
        }
        val trustRoot = when {
            googleRootMatched -> TeeTrustRoot.GOOGLE
            chain.any(::looksLikeAospAttestationCert) -> TeeTrustRoot.AOSP
            else -> TeeTrustRoot.FACTORY
        }
        return CertificateTrustResult(
            trustRoot = trustRoot,
            chainLength = chain.size,
            chainSignatureValid = chainSignatureValid,
            rootFingerprint = rootFingerprint,
            googleRootMatched = googleRootMatched,
            issuerMismatches = issuerMismatches,
            validityIssues = validityIssues,
            legacyFactoryChain = legacyFactoryChain,
            rkpIndicatorsPresent = rkpIndicatorsPresent,
            authorization = inspectCertificateAuthorities(chain),
            signatureStatus = signatureStatus,
        )
    }

    private fun inspectCertificateValidity(
        index: Int,
        cert: X509Certificate,
        now: Date,
        legacyFactoryChain: Boolean,
    ): CertificateValidityIssue? {
        val throwable = runCatching { cert.checkValidity(now) }.exceptionOrNull() ?: return null
        val kind = when (throwable) {
            is CertificateExpiredException -> CertificateValidityIssueKind.EXPIRED
            is CertificateNotYetValidException -> CertificateValidityIssueKind.NOT_YET_VALID
            else -> CertificateValidityIssueKind.OTHER
        }
        // Only non-leaf expiration (index > 0) is part of immutable factory keybox provisioning.
        // Leaf certificates are freshly generated during the scan, and CertificateNotYetValidException
        // is never exempted by Google's verifier.
        val policyStatus = if (
            legacyFactoryChain &&
            index > 0 &&
            kind == CertificateValidityIssueKind.EXPIRED
        ) {
            CertificateValidityPolicyStatus.EXEMPT_LEGACY_FACTORY_EXPIRY
        } else {
            CertificateValidityPolicyStatus.ENFORCED
        }
        val failureName = FailureName.of(throwable)
        val summary = when (policyStatus) {
            CertificateValidityPolicyStatus.EXEMPT_LEGACY_FACTORY_EXPIRY ->
                "Certificate ${index + 1} expired (legacy Google factory chain; trusted unless revoked)."
            CertificateValidityPolicyStatus.ENFORCED ->
                "Certificate ${index + 1} validity issue: $failureName."
        }
        return CertificateValidityIssue(
            certificateIndex = index,
            kind = kind,
            policyStatus = policyStatus,
            failureName = failureName,
            summary = summary,
        )
    }

    private fun verifyChainSignatures(chain: List<X509Certificate>): CertificateValidationStatus {
        val failure = runCatching {
            chain.zipWithNext().forEach { (cert, issuer) ->
                cert.verify(issuer.publicKey)
            }
            chain.last().verify(chain.last().publicKey)
        }.exceptionOrNull()
        return when (failure) {
            null -> CertificateValidationStatus.VERIFIED
            is InvalidKeyException, is SignatureException -> CertificateValidationStatus.INVALID
            else -> CertificateValidationStatus.INCONCLUSIVE
        }
    }

    private fun hasRkpIndicators(chain: List<X509Certificate>): Boolean {
        if (chain.any { it.getExtensionValue(PROVISIONING_INFO_OID) != null }) {
            return true
        }
        if (chain.drop(1).any(::isGoogleRkpIntermediate)) {
            return true
        }
        return isGoogleRkpRoot(chain.last())
    }

    private fun isLegacyGoogleFactoryRoot(cert: X509Certificate): Boolean {
        return extractRdnValues(cert.subjectX500Principal, BCStyle.SERIALNUMBER).any { serial ->
            serial.equals(LEGACY_GOOGLE_FACTORY_ROOT_SERIAL, ignoreCase = true)
        }
    }

    private fun isGoogleRkpIntermediate(cert: X509Certificate): Boolean {
        val commonNames = extractRdnValues(cert.subjectX500Principal, BCStyle.CN)
        val organizations = extractRdnValues(cert.subjectX500Principal, BCStyle.O)
        return commonNames.any { it.startsWith(GOOGLE_RKP_INTERMEDIATE_CN_PREFIX, ignoreCase = true) } &&
            organizations.any { it.equals(GOOGLE_ORGANIZATION, ignoreCase = true) }
    }

    private fun isGoogleRkpRoot(cert: X509Certificate): Boolean {
        val commonNames = extractRdnValues(cert.subjectX500Principal, BCStyle.CN)
        val organizations = extractRdnValues(cert.subjectX500Principal, BCStyle.O)
        return commonNames.any { it.equals(GOOGLE_RKP_ROOT_CN, ignoreCase = true) } &&
            organizations.any { it.equals(GOOGLE_ORGANIZATION, ignoreCase = true) }
    }

    private fun extractRdnValues(
        principal: X500Principal,
        oid: ASN1ObjectIdentifier,
    ): List<String> {
        return runCatching {
            val x500Name = X500Name.getInstance(principal.encoded)
            x500Name.getRDNs(oid).flatMap { rdn ->
                rdn.typesAndValues.map { attr -> IETFUtils.valueToString(attr.value) }
            }
        }.getOrDefault(emptyList())
    }

    private fun looksLikeAospAttestationCert(cert: X509Certificate): Boolean {
        val subject = cert.subjectX500Principal.name
        val issuer = cert.issuerX500Principal.name
        return AOSP_PATTERNS.any { pattern ->
            subject.contains(pattern, ignoreCase = true) || issuer.contains(
                pattern,
                ignoreCase = true
            )
        }
    }

    private fun ByteArray.sha256(): String {
        return java.security.MessageDigest.getInstance("SHA-256")
            .digest(this)
            .joinToString(separator = "") { byte -> "%02x".format(byte) }
    }

    public companion object {
        private const val MIN_ATTESTATION_CHAIN_LENGTH = 3
        private const val PROVISIONING_INFO_OID = "1.3.6.1.4.1.11129.2.1.30"
        private const val LEGACY_GOOGLE_FACTORY_ROOT_SERIAL = "f92009e853b6b045"
        private const val GOOGLE_ORGANIZATION = "Google LLC"
        private const val GOOGLE_RKP_INTERMEDIATE_CN_PREFIX = "Droid CA"
        private const val GOOGLE_RKP_ROOT_CN = "Key Attestation CA1"
        private val AOSP_PATTERNS = listOf(
            "Android Keystore Software Attestation",
            "Software Attestation",
            "CN=Android, O=Android, C=US",
        )
    }
}

public enum class CertificateValidityIssueKind {
    EXPIRED,
    NOT_YET_VALID,
    OTHER,
}

public enum class CertificateValidityPolicyStatus {
    ENFORCED,
    EXEMPT_LEGACY_FACTORY_EXPIRY,
}

public data class CertificateValidityIssue(
    val certificateIndex: Int,
    val kind: CertificateValidityIssueKind,
    val policyStatus: CertificateValidityPolicyStatus,
    val failureName: String,
    val summary: String,
)

public data class CertificateTrustResult(
    val trustRoot: TeeTrustRoot = TeeTrustRoot.UNKNOWN,
    val chainLength: Int = 0,
    val chainSignatureValid: Boolean = false,
    val rootFingerprint: String? = null,
    val googleRootMatched: Boolean = false,
    val issuerMismatches: List<String> = emptyList(),
    val validityIssues: List<CertificateValidityIssue> = emptyList(),
    val legacyFactoryChain: Boolean = false,
    val rkpIndicatorsPresent: Boolean = false,
    val authorization: CertificateAuthorizationResult = CertificateAuthorizationResult(),
    val signatureStatus: CertificateValidationStatus = if (chainSignatureValid) {
        CertificateValidationStatus.VERIFIED
    } else CertificateValidationStatus.INCONCLUSIVE,
) {
    public val enforcedValidityIssues: List<CertificateValidityIssue>
        get() = validityIssues.filter { it.policyStatus == CertificateValidityPolicyStatus.ENFORCED }

    public val exemptLegacyFactoryExpiries: List<CertificateValidityIssue>
        get() = validityIssues.filter {
            it.policyStatus == CertificateValidityPolicyStatus.EXEMPT_LEGACY_FACTORY_EXPIRY
        }
}
