package com.eltavine.duckdetector.capability.attestation.data

import java.security.InvalidKeyException
import java.security.NoSuchAlgorithmException
import java.security.NoSuchProviderException
import java.security.SignatureException
import java.security.cert.CertificateException
import java.security.cert.CertificateParsingException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CertificateAuthorizationTest {
    private val root = StubX509Certificate("CN=Root", "CN=Root", basicConstraintsValue = 0)
    private val leaf = StubX509Certificate("CN=Target", "CN=AK")

    @Test fun `unlimited delegation and absent KU are allowed and anchor pathLen is ignored`() {
        val ak = StubX509Certificate("CN=AK", "CN=Issuer", basicConstraintsValue = Int.MAX_VALUE)
        val issuer = StubX509Certificate("CN=Issuer", "CN=Root", basicConstraintsValue = Int.MAX_VALUE)
        assertEquals(true,
            inspectCertificateAuthorities(listOf(leaf, ak, issuer, root)).verified)
    }

    @Test fun `valid signatures do not authorize a pathLen zero parent to delegate another CA`() {
        val delegated = StubX509Certificate("CN=AK", "CN=Parent", basicConstraintsValue = 0)
        val parent = StubX509Certificate("CN=Parent", "CN=Root", basicConstraintsValue = 0)
        val result = CertificateTrustAnalyzer(AttestationRootMatcher { it === root })
            .inspect(listOf(leaf, delegated, parent, root))
        assertTrue(result.chainSignatureValid)
        assertEquals(false, result.authorization.verified)
        assertEquals(CertificateAuthorityIssueKind.PATH_LENGTH_EXCEEDED, result.authorization.issues.single().kind)
        assertEquals(2, result.authorization.issues.single().certificateIndex)
    }

    @Test fun `self issued intermediate does not consume path length but still needs authorization`() {
        val rollover = StubX509Certificate("CN=AK", "CN=AK", basicConstraintsValue = 0)
        val parent = StubX509Certificate("CN=AK", "CN=Root", basicConstraintsValue = 0)
        assertEquals(true,
            inspectCertificateAuthorities(listOf(leaf, rollover, parent, root)).verified)
        val forbidden = StubX509Certificate("CN=AK", "CN=AK", basicConstraintsValue = 0,
            keyUsageValue = BooleanArray(9))
        assertEquals(false,
            inspectCertificateAuthorities(listOf(leaf, forbidden, parent, root)).verified)
    }

    @Test fun `path length one permits exactly one non self issued intermediate`() {
        val ak = StubX509Certificate("CN=AK", "CN=Issuer", basicConstraintsValue = 0)
        val issuer = StubX509Certificate("CN=Issuer", "CN=Root", basicConstraintsValue = 1)
        assertEquals(true,
            inspectCertificateAuthorities(listOf(leaf, ak, issuer, root)).verified)
    }

    @Test fun `target CA and anchor permissions do not consume intermediate authorization budget`() {
        val usage = BooleanArray(9).also { it[5] = true }
        val target = StubX509Certificate("CN=Target", "CN=AK", basicConstraintsValue = 0, keyUsageValue = usage)
        val ak = StubX509Certificate("CN=AK", "CN=Root", basicConstraintsValue = 0, keyUsageValue = usage)
        val anchor = StubX509Certificate("CN=Root", "CN=Root", basicConstraintsValue = -1,
            extensions = mapOf("2.5.29.19" to byteArrayOf(4, 2, 48, 0)), keyUsageValue = BooleanArray(9))
        assertEquals(true,
            inspectCertificateAuthorities(listOf(target, ak, anchor)).verified)
    }

    @Test fun `explicit non CA and present KU without certSign are rejected`() {
        val notCa = StubX509Certificate("CN=AK", "CN=Root",
            extensions = mapOf("2.5.29.19" to byteArrayOf(4, 2, 48, 0)), keyUsageValue = booleanArrayOf(true))
        val result = inspectCertificateAuthorities(listOf(leaf, notCa, root))
        assertEquals(false, result.verified)
        assertEquals(setOf(CertificateAuthorityIssueKind.NOT_CA, CertificateAuthorityIssueKind.CERT_SIGN_FORBIDDEN),
            result.issues.map { it.kind }.toSet())
    }

    @Test fun `missing or unreadable constraints cannot become verified`() {
        for (ak in listOf(
            StubX509Certificate("CN=AK", "CN=Root"),
            StubX509Certificate("CN=AK", "CN=Root", constraintError = CertificateParsingException("malformed")),
        )) {
            assertEquals(false,
                inspectCertificateAuthorities(listOf(leaf, ak, root)).verified)
        }
        assertEquals(false, inspectCertificateAuthorities(emptyList()).verified)
    }

    @Test fun `unavailable and rejected signatures are invalid`() {
        for (failure in listOf(
            NoSuchAlgorithmException("unavailable"),
            NoSuchProviderException("unavailable"),
            CertificateException("encoding unavailable"),
            InvalidKeyException("incorrect key"),
            SignatureException("bad signature"),
        )) {
            val ak = StubX509Certificate("CN=AK", "CN=Root", basicConstraintsValue = 0, verifyError = failure)
            val result = CertificateTrustAnalyzer(AttestationRootMatcher { it === root })
                .inspect(listOf(leaf, ak, root))
            assertFalse(result.chainSignatureValid)
        }
    }

    @Test fun `an unavailable leaf never skips an invalid intermediate or the root signature`() {
        val unavailable = StubX509Certificate("CN=Target", "CN=AK", verifyError = NoSuchAlgorithmException("unsupported"))
        val invalid = StubX509Certificate("CN=AK", "CN=Root", basicConstraintsValue = 0,
            verifyError = SignatureException("invalid intermediate"))
        val result = CertificateTrustAnalyzer(AttestationRootMatcher { it === root })
            .inspect(listOf(unavailable, invalid, root))
        assertFalse(result.chainSignatureValid)
        assertEquals(listOf(1, 1, 1), listOf(unavailable.verificationCalls, invalid.verificationCalls, root.verificationCalls))
    }

    @Test fun `missing or explicitly false CA constraints do not invent a path length violation`() {
        val issuer = StubX509Certificate("CN=Issuer", "CN=Root", basicConstraintsValue = 0)
        for (extensions in listOf(emptyMap(), mapOf("2.5.29.19" to byteArrayOf(4, 2, 48, 0)))) {
            val ak = StubX509Certificate("CN=AK", "CN=Issuer", extensions = extensions)
            val result = inspectCertificateAuthorities(listOf(leaf, ak, issuer, root))
            assertFalse(result.verified)
            assertTrue(result.issues.none { it.kind == CertificateAuthorityIssueKind.PATH_LENGTH_EXCEEDED })
        }
    }
}
