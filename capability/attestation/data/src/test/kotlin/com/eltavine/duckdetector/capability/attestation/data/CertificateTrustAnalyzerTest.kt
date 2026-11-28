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
import java.security.SignatureException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.util.Date
import javax.security.auth.x500.X500Principal
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CertificateTrustAnalyzerTest {

    private val now = Date(1_795_900_000_000L) // 2026-11-28 UTC

    @Test
    fun `expired non-leaf certs in verified legacy google factory chain are exempt`() {
        val root = StubX509Certificate(
            subject = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            publicKeyBytes = byteArrayOf(1, 2, 3),
            validityError = CertificateExpiredException("expired root"),
        )
        val intermediate = StubX509Certificate(
            subject = "2.5.4.5=12345678, 2.5.4.12=TEE",
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            validityError = CertificateExpiredException("expired intermediate"),
        )
        val leaf = StubX509Certificate(
            subject = "CN=DuckDetector Tee, O=Eltavine",
            issuer = "2.5.4.5=12345678, 2.5.4.12=TEE",
        )
        val analyzer = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { it === root },
            nowProvider = { now },
        )

        val result = analyzer.inspect(listOf(leaf, intermediate, root))

        assertEquals(TeeTrustRoot.GOOGLE, result.trustRoot)
        assertTrue(result.chainSignatureValid)
        assertTrue(result.legacyFactoryChain)
        assertFalse(result.rkpIndicatorsPresent)
        assertTrue(result.enforcedValidityIssues.isEmpty())
        assertEquals(listOf(1, 2), result.exemptLegacyFactoryExpiries.map { it.certificateIndex })
        assertTrue(
            result.exemptLegacyFactoryExpiries.all {
                it.kind == CertificateValidityIssueKind.EXPIRED &&
                    it.policyStatus == CertificateValidityPolicyStatus.EXEMPT_LEGACY_FACTORY_EXPIRY
            },
        )
    }

    @Test
    fun `not-yet-valid certificate in legacy google factory chain remains enforced`() {
        val root = StubX509Certificate(
            subject = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
        )
        val intermediate = StubX509Certificate(
            subject = "2.5.4.5=12345678, 2.5.4.12=TEE",
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            validityError = CertificateNotYetValidException("future notBefore"),
        )
        val leaf = StubX509Certificate(
            subject = "CN=DuckDetector Tee, O=Eltavine",
            issuer = "2.5.4.5=12345678, 2.5.4.12=TEE",
        )
        val analyzer = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { it === root },
            nowProvider = { now },
        )

        val result = analyzer.inspect(listOf(leaf, intermediate, root))

        assertTrue(result.legacyFactoryChain)
        assertTrue(result.exemptLegacyFactoryExpiries.isEmpty())
        assertEquals(1, result.enforcedValidityIssues.size)
        assertEquals(CertificateValidityIssueKind.NOT_YET_VALID, result.enforcedValidityIssues.single().kind)
    }

    @Test
    fun `expired freshly generated leaf certificate remains enforced on legacy factory chain`() {
        val root = StubX509Certificate(
            subject = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
        )
        val intermediate = StubX509Certificate(
            subject = "2.5.4.5=12345678, 2.5.4.12=TEE",
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
        )
        val leaf = StubX509Certificate(
            subject = "CN=DuckDetector Tee, O=Eltavine",
            issuer = "2.5.4.5=12345678, 2.5.4.12=TEE",
            validityError = CertificateExpiredException("expired leaf"),
        )
        val analyzer = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { it === root },
            nowProvider = { now },
        )

        val result = analyzer.inspect(listOf(leaf, intermediate, root))

        assertTrue(result.legacyFactoryChain)
        assertTrue(result.exemptLegacyFactoryExpiries.isEmpty())
        assertEquals(listOf(0), result.enforcedValidityIssues.map { it.certificateIndex })
    }

    @Test
    fun `two-certificate chain is not treated as legacy factory chain`() {
        val root = StubX509Certificate(
            subject = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            validityError = CertificateExpiredException("expired root"),
        )
        val leaf = StubX509Certificate(
            subject = "CN=DuckDetector Tee, O=Eltavine",
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
        )
        val analyzer = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { it === root },
            nowProvider = { now },
        )

        val result = analyzer.inspect(listOf(leaf, root))

        assertFalse(result.legacyFactoryChain)
        assertTrue(result.exemptLegacyFactoryExpiries.isEmpty())
        assertEquals(listOf(1), result.enforcedValidityIssues.map { it.certificateIndex })
    }

    @Test
    fun `expired rkp chain under ecdsa root remains strictly enforced`() {
        val root = StubX509Certificate(
            subject = "CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US",
            issuer = "CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US",
        )
        val serverCert = StubX509Certificate(
            subject = "CN=Droid CA3, O=Google LLC",
            issuer = "CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US",
        )
        val attestationCert = StubX509Certificate(
            subject = "CN=RKP Attest, O=TEE",
            issuer = "CN=Droid CA3, O=Google LLC",
            extensions = mapOf(TEST_PROVISIONING_INFO_OID to byteArrayOf(0x04, 0x01, 0x00)),
            validityError = CertificateExpiredException("rkp expired"),
        )
        val leaf = StubX509Certificate(
            subject = "CN=DuckDetector Tee, O=Eltavine",
            issuer = "CN=RKP Attest, O=TEE",
        )
        val analyzer = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { it === root },
            nowProvider = { now },
        )

        val result = analyzer.inspect(listOf(leaf, attestationCert, serverCert, root))

        assertTrue(result.rkpIndicatorsPresent)
        assertFalse(result.legacyFactoryChain)
        assertTrue(result.exemptLegacyFactoryExpiries.isEmpty())
        assertEquals(listOf(1), result.enforcedValidityIssues.map { it.certificateIndex })
    }

    @Test
    fun `expired historical rkp chain under legacy rsa root via droid ca remains strictly enforced`() {
        val root = StubX509Certificate(
            subject = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
        )
        val droidCa2 = StubX509Certificate(
            subject = "CN=Droid CA2, O=Google LLC",
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            validityError = CertificateExpiredException("rkp intermediate expired"),
        )
        val attestationCert = StubX509Certificate(
            subject = "CN=RKP Attest, O=TEE",
            issuer = "CN=Droid CA2, O=Google LLC",
            validityError = CertificateExpiredException("rkp attest expired"),
        )
        val leaf = StubX509Certificate(
            subject = "CN=DuckDetector Tee, O=Eltavine",
            issuer = "CN=RKP Attest, O=TEE",
        )
        val analyzer = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { it === root },
            nowProvider = { now },
        )

        val result = analyzer.inspect(listOf(leaf, attestationCert, droidCa2, root))

        assertTrue(result.rkpIndicatorsPresent)
        assertFalse(result.legacyFactoryChain)
        assertTrue(result.exemptLegacyFactoryExpiries.isEmpty())
        assertEquals(listOf(1, 2), result.enforcedValidityIssues.map { it.certificateIndex })
    }

    @Test
    fun `expired chain with invalid signature or unpinned root is not exempted`() {
        val root = StubX509Certificate(
            subject = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            validityError = CertificateExpiredException("expired root"),
        )
        val intermediate = StubX509Certificate(
            subject = "2.5.4.5=12345678, 2.5.4.12=TEE",
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            validityError = CertificateExpiredException("expired intermediate"),
            verifyError = SignatureException("bad sig"),
        )
        val leaf = StubX509Certificate(
            subject = "CN=DuckDetector Tee, O=Eltavine",
            issuer = "2.5.4.5=12345678, 2.5.4.12=TEE",
        )

        val badSigResult = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { it === root },
            nowProvider = { now },
        ).inspect(listOf(leaf, intermediate, root))

        assertFalse(badSigResult.chainSignatureValid)
        assertFalse(badSigResult.legacyFactoryChain)
        assertTrue(badSigResult.exemptLegacyFactoryExpiries.isEmpty())
        assertEquals(listOf(1, 2), badSigResult.enforcedValidityIssues.map { it.certificateIndex })

        val unpinnedRoot = StubX509Certificate(
            subject = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            validityError = CertificateExpiredException("expired spoofed root"),
        )
        val validIntermediate = StubX509Certificate(
            subject = "2.5.4.5=12345678, 2.5.4.12=TEE",
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            validityError = CertificateExpiredException("expired intermediate"),
        )
        val unpinnedResult = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { false },
            nowProvider = { now },
        ).inspect(listOf(leaf, validIntermediate, unpinnedRoot))

        assertEquals(TeeTrustRoot.FACTORY, unpinnedResult.trustRoot)
        assertFalse(unpinnedResult.legacyFactoryChain)
        assertTrue(unpinnedResult.exemptLegacyFactoryExpiries.isEmpty())
        assertEquals(listOf(1, 2), unpinnedResult.enforcedValidityIssues.map { it.certificateIndex })
    }

    @Test
    fun `broken issuer chaining prevents legacy factory expiry exemption`() {
        val root = StubX509Certificate(
            subject = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            issuer = TEST_LEGACY_GOOGLE_ROOT_SUBJECT,
            validityError = CertificateExpiredException("expired root"),
        )
        val intermediate = StubX509Certificate(
            subject = "2.5.4.5=12345678, 2.5.4.12=TEE",
            issuer = "CN=Wrong Issuer",
            validityError = CertificateExpiredException("expired intermediate"),
        )
        val leaf = StubX509Certificate(
            subject = "CN=DuckDetector Tee, O=Eltavine",
            issuer = "2.5.4.5=12345678, 2.5.4.12=TEE",
        )

        val result = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { it === root },
            nowProvider = { now },
        ).inspect(listOf(leaf, intermediate, root))

        assertTrue(result.issuerMismatches.isNotEmpty())
        assertFalse(result.legacyFactoryChain)
        assertTrue(result.exemptLegacyFactoryExpiries.isEmpty())
        assertEquals(listOf(1, 2), result.enforcedValidityIssues.map { it.certificateIndex })
    }

    @Test
    fun `real bundled google rsa root pem matches legacy factory serial number rdn`() {
        val realRoot = parseTestPemCertificate(BUNDLED_LEGACY_GOOGLE_ROOT_PEM)
        val intermediate = StubX509Certificate(
            subject = X500Principal("2.5.4.5=abcdef01, 2.5.4.12=TEE"),
            issuer = realRoot.subjectX500Principal,
            validityError = CertificateExpiredException("expired factory intermediate"),
        )
        val leaf = StubX509Certificate(
            subject = X500Principal("CN=DuckDetector Tee, O=Eltavine"),
            issuer = intermediate.subjectX500Principal,
        )
        // Evaluate past the bundled 2042 root's notAfter so JCA throws a real CertificateExpiredException.
        val after2042 = Date(2_500_000_000_000L)
        val analyzer = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { it.encoded.contentEquals(realRoot.encoded) },
            nowProvider = { after2042 },
        )

        val result = analyzer.inspect(listOf(leaf, intermediate, realRoot))

        assertTrue(result.googleRootMatched)
        assertTrue(result.chainSignatureValid)
        assertTrue(result.legacyFactoryChain)
        assertFalse(result.rkpIndicatorsPresent)
        assertTrue(result.enforcedValidityIssues.isEmpty())
        assertEquals(listOf(1, 2), result.exemptLegacyFactoryExpiries.map { it.certificateIndex })
    }

    @Test
    fun `real bundled google ecdsa rkp root pem is recognized as rkp and never exempted`() {
        val realEcdsaRoot = parseTestPemCertificate(BUNDLED_RKP_ECDSA_ROOT_PEM)
        val intermediate = StubX509Certificate(
            subject = X500Principal("CN=RKP Intermediate, O=Google LLC"),
            issuer = realEcdsaRoot.subjectX500Principal,
            validityError = CertificateExpiredException("expired rkp cert"),
        )
        val leaf = StubX509Certificate(
            subject = X500Principal("CN=DuckDetector Tee, O=Eltavine"),
            issuer = intermediate.subjectX500Principal,
        )
        val analyzer = CertificateTrustAnalyzer(
            googleRoots = AttestationRootMatcher { it.encoded.contentEquals(realEcdsaRoot.encoded) },
            nowProvider = { now },
        )

        val result = analyzer.inspect(listOf(leaf, intermediate, realEcdsaRoot))

        assertTrue(result.googleRootMatched)
        assertTrue(result.rkpIndicatorsPresent)
        assertFalse(result.legacyFactoryChain)
        assertTrue(result.exemptLegacyFactoryExpiries.isEmpty())
        assertEquals(listOf(1), result.enforcedValidityIssues.map { it.certificateIndex })
    }
}
