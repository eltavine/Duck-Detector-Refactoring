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
        assertEquals(CertificateValidationStatus.VERIFIED,
            inspectCertificateAuthorities(listOf(leaf, ak, issuer, root)).status)
    }

    @Test fun `valid signatures do not authorize a pathLen zero parent to delegate another CA`() {
        val delegated = StubX509Certificate("CN=AK", "CN=Parent", basicConstraintsValue = 0)
        val parent = StubX509Certificate("CN=Parent", "CN=Root", basicConstraintsValue = 0)
        val result = CertificateTrustAnalyzer(AttestationRootMatcher { it === root })
            .inspect(listOf(leaf, delegated, parent, root))
        assertTrue(result.chainSignatureValid)
        assertEquals(CertificateValidationStatus.VERIFIED, result.signatureStatus)
        assertEquals(CertificateValidationStatus.INVALID, result.authorization.status)
        assertEquals(CertificateAuthorityIssueKind.PATH_LENGTH_EXCEEDED, result.authorization.issues.single().kind)
        assertEquals(2, result.authorization.issues.single().certificateIndex)
    }

    @Test fun `self issued intermediate does not consume path length but still needs authorization`() {
        val rollover = StubX509Certificate("CN=AK", "CN=AK", basicConstraintsValue = 0)
        val parent = StubX509Certificate("CN=AK", "CN=Root", basicConstraintsValue = 0)
        assertEquals(CertificateValidationStatus.VERIFIED,
            inspectCertificateAuthorities(listOf(leaf, rollover, parent, root)).status)
        val forbidden = StubX509Certificate("CN=AK", "CN=AK", basicConstraintsValue = 0,
            keyUsageValue = BooleanArray(9))
        assertEquals(CertificateValidationStatus.INVALID,
            inspectCertificateAuthorities(listOf(leaf, forbidden, parent, root)).status)
    }

    @Test fun `path length one permits exactly one non self issued intermediate`() {
        val ak = StubX509Certificate("CN=AK", "CN=Issuer", basicConstraintsValue = 0)
        val issuer = StubX509Certificate("CN=Issuer", "CN=Root", basicConstraintsValue = 1)
        assertEquals(CertificateValidationStatus.VERIFIED,
            inspectCertificateAuthorities(listOf(leaf, ak, issuer, root)).status)
    }

    @Test fun `target CA and anchor permissions do not consume intermediate authorization budget`() {
        val usage = BooleanArray(9).also { it[5] = true }
        val target = StubX509Certificate("CN=Target", "CN=AK", basicConstraintsValue = 0, keyUsageValue = usage)
        val ak = StubX509Certificate("CN=AK", "CN=Root", basicConstraintsValue = 0, keyUsageValue = usage)
        val anchor = StubX509Certificate("CN=Root", "CN=Root", basicConstraintsValue = -1,
            extensions = mapOf("2.5.29.19" to byteArrayOf(4, 2, 48, 0)), keyUsageValue = BooleanArray(9))
        assertEquals(CertificateValidationStatus.VERIFIED,
            inspectCertificateAuthorities(listOf(target, ak, anchor)).status)
    }

    @Test fun `explicit non CA and present KU without certSign are rejected`() {
        val notCa = StubX509Certificate("CN=AK", "CN=Root",
            extensions = mapOf("2.5.29.19" to byteArrayOf(4, 2, 48, 0)), keyUsageValue = booleanArrayOf(true))
        val result = inspectCertificateAuthorities(listOf(leaf, notCa, root))
        assertEquals(CertificateValidationStatus.INVALID, result.status)
        assertEquals(setOf(CertificateAuthorityIssueKind.NOT_CA, CertificateAuthorityIssueKind.CERT_SIGN_FORBIDDEN),
            result.issues.map { it.kind }.toSet())
    }

    @Test fun `missing or unreadable constraints cannot become verified`() {
        for (ak in listOf(
            StubX509Certificate("CN=AK", "CN=Root"),
            StubX509Certificate("CN=AK", "CN=Root", constraintError = CertificateParsingException("malformed")),
        )) {
            assertEquals(CertificateValidationStatus.INCONCLUSIVE,
                inspectCertificateAuthorities(listOf(leaf, ak, root)).status)
        }
        assertEquals(CertificateValidationStatus.INCONCLUSIVE, inspectCertificateAuthorities(emptyList()).status)
    }

    @Test fun `unsupported signature verification is distinct from a rejected signature`() {
        for ((failure, expected) in listOf(
            NoSuchAlgorithmException("unavailable") to CertificateValidationStatus.INCONCLUSIVE,
            NoSuchProviderException("unavailable") to CertificateValidationStatus.INCONCLUSIVE,
            CertificateException("encoding unavailable") to CertificateValidationStatus.INCONCLUSIVE,
            InvalidKeyException("incorrect key") to CertificateValidationStatus.INVALID,
            SignatureException("bad signature") to CertificateValidationStatus.INVALID,
        )) {
            val ak = StubX509Certificate("CN=AK", "CN=Root", basicConstraintsValue = 0, verifyError = failure)
            val result = CertificateTrustAnalyzer(AttestationRootMatcher { it === root })
                .inspect(listOf(leaf, ak, root))
            assertEquals(expected, result.signatureStatus)
            assertFalse(result.chainSignatureValid)
        }
    }
}
