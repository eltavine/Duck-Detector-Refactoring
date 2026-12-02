package com.eltavine.duckdetector.features.tee.data.verification.certificate

import com.eltavine.duckdetector.capability.attestation.data.AttestationExtensionParser
import com.eltavine.duckdetector.capability.attestation.data.AttestationRootMatcher
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustAnalyzer
import com.eltavine.duckdetector.capability.attestation.data.CertificateValidationStatus
import com.eltavine.duckdetector.features.tee.data.verification.rkp.RkpExtensionAnalyzer
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.Extensions
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemAttestationChainVerifierTest {
    @Test
    fun `official factory and both RKP roots satisfy issuance authorization`() {
        // Public fixtures from android/keyattestation d23d7f5; validity and CRL are separate policies.
        val roots = setOf(
            "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
            "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
        )
        val verifier = SystemAttestationChainVerifier(CertificateTrustAnalyzer(AttestationRootMatcher {
            it.publicKey.encoded.sha256() in roots
        }))
        for (name in listOf("factory-strongbox.pem", "factory-sony.pem", "rkp-legacy-root.pem", "rkp-2026-root.pem")) {
            val chain = loadChain(name)
            val extension = ASN1OctetString.getInstance(chain.first().getExtensionValue(ATTESTATION_OID)).octets
            val nonce = ASN1OctetString.getInstance(ASN1Sequence.getInstance(extension).getObjectAt(4)).octets
            val result = verifier.inspect(AttestationExtensionParser().parse(chain, nonce))
            assertEquals("$name: ${result.detail}", CertificateValidationStatus.VERIFIED, result.status)
            assertTrue(result.trust.chainSignatureValid)
            assertTrue(result.trust.googleRootMatched)
            assertEquals(if (name.startsWith("rkp")) AttestationIssuerKind.RKP else AttestationIssuerKind.FACTORY, result.issuerKind)
            if (result.issuerKind == AttestationIssuerKind.RKP) {
                val rkp = RkpExtensionAnalyzer().analyze(chain, result)
                assertTrue("$name: ${rkp.provisioningInfoIssue}", rkp.serverSigned)
                assertTrue(rkp.provisioned)
            }
        }
    }

    @Test
    fun `a leaked AK cannot delegate another CA even with unlimited path length or forged provisioning`() {
        for (kind in AttestationIssuerKind.entries) {
            val fixture = SignedChain(kind)
            for (injected in listOf(SigningKey("CN=Injected CA"), SigningKey(fixture.ak.name))) {
                val chain = listOf(
                    certificate(fixture.target, injected, attestation = true),
                    certificate(injected, fixture.ak, provisioning = true),
                ) + fixture.chain.drop(1)
                val result = fixture.inspect(chain)
                assertTrue(result.trust.chainSignatureValid)
                assertEquals(CertificateValidationStatus.VERIFIED, result.trust.authorization.status)
                assertEquals(kind, result.issuerKind)
                assertEquals(CertificateValidationStatus.INVALID, result.status)
                assertFalse(RkpExtensionAnalyzer().analyze(chain, result).serverSigned)
            }
        }
    }

    @Test
    fun `an AK attestation extension cannot certify a different target`() {
        val fixture = SignedChain()
        val chain = listOf(fixture.chain.first(), certificate(fixture.ak, fixture.issuer, attestation = true)) + fixture.chain.drop(2)
        val result = fixture.inspect(chain)
        assertTrue(result.trust.chainSignatureValid)
        assertEquals(1, result.structure.trustedAttestationIndex)
        assertEquals(CertificateValidationStatus.INVALID, result.status)
    }

    @Test
    fun `missing target attestation and mismatched challenge cannot become verified`() {
        val fixture = SignedChain()
        val noAttestation = listOf(certificate(fixture.target, fixture.ak)) + fixture.chain.drop(1)
        assertEquals(CertificateValidationStatus.INVALID, fixture.inspect(noAttestation).status)
        assertEquals(CertificateValidationStatus.INVALID, fixture.inspect(nonce = byteArrayOf(99)).status)
    }

    @Test
    fun `factory compatibility authorizes direct target signing but never another intermediate`() {
        val fixture = SignedChain(akCa = false, akUsage = KeyUsage.digitalSignature)
        val normal = fixture.inspect()
        assertEquals(CertificateValidationStatus.INVALID, normal.trust.authorization.status)
        assertEquals(CertificateValidationStatus.VERIFIED, normal.status)
        val injected = SigningKey("CN=Injected CA")
        val attack = listOf(
            certificate(fixture.target, injected, attestation = true),
            certificate(injected, fixture.ak),
        ) + fixture.chain.drop(1)
        assertEquals(CertificateValidationStatus.INVALID, fixture.inspect(attack).status)
        assertEquals(CertificateValidationStatus.INVALID,
            SignedChain(AttestationIssuerKind.RKP, akCa = false, akUsage = KeyUsage.digitalSignature).inspect().status)
    }

    @Test
    fun `missing constraints remain inconclusive and explicit upstream path limits remain invalid`() {
        assertEquals(CertificateValidationStatus.INCONCLUSIVE, SignedChain(akCa = null).inspect().status)
        assertEquals(CertificateValidationStatus.INCONCLUSIVE,
            SignedChain(akCa = false, akUsage = KeyUsage.digitalSignature, issuerCa = null).inspect().status)
        val result = SignedChain(issuerPathLength = 0).inspect()
        assertTrue(result.trust.chainSignatureValid)
        assertEquals(CertificateValidationStatus.INVALID, result.status)
    }

    @Test
    fun `unknown authenticated prefixes never inherit an issuance role`() {
        val fixture = SignedChain()
        val verifier = SystemAttestationChainVerifier(fixture.trustAnalyzer, profiles = emptyList())
        val result = verifier.inspect(AttestationExtensionParser().parse(fixture.chain, NONCE))
        assertTrue(result.trust.chainSignatureValid)
        assertEquals(CertificateValidationStatus.INCONCLUSIVE, result.status)
        assertNull(result.issuerKind)
    }
}

internal fun loadChain(name: String): List<X509Certificate> =
    requireNotNull(SystemAttestationChainVerifierTest::class.java.getResourceAsStream("/attestation/$name")).use {
        CertificateFactory.getInstance("X.509").generateCertificates(it).map { cert -> cert as X509Certificate }
    }

private const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
private val NONCE = ByteArray(32) { it.toByte() }

private class SigningKey(val name: String) {
    val keys: KeyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
}

private class SignedChain(
    kind: AttestationIssuerKind = AttestationIssuerKind.FACTORY,
    akCa: Boolean? = true,
    akUsage: Int? = KeyUsage.keyCertSign,
    issuerPathLength: Int? = null,
    issuerCa: Boolean? = true,
) {
    private val root = SigningKey("CN=Root")
    val issuer = SigningKey("CN=Issuer")
    val server = SigningKey("CN=Server")
    val ak = SigningKey("CN=AK")
    val target = SigningKey("CN=Target")
    val chain = listOf(
        certificate(target, ak, attestation = true),
        certificate(ak, if (kind == AttestationIssuerKind.RKP) server else issuer,
            ca = akCa, usage = akUsage, provisioning = kind == AttestationIssuerKind.RKP),
    ) + (if (kind == AttestationIssuerKind.RKP) listOf(certificate(server, issuer)) else emptyList()) + listOf(
        certificate(issuer, root, ca = issuerCa, pathLength = issuerPathLength),
        certificate(root, root, pathLength = 0),
    )
    // Synthetic trust anchors and issuer profiles are confined to this verifier instance.
    val trustAnalyzer = CertificateTrustAnalyzer(AttestationRootMatcher {
        it.publicKey.encoded.contentEquals(root.keys.public.encoded)
    })
    private val verifier = SystemAttestationChainVerifier(trustAnalyzer, profiles = listOf(
        AttestationIssuerProfile(root.keys.public.encoded.sha256(), issuer.keys.public.encoded.sha256(), kind),
    ))

    fun inspect(certs: List<X509Certificate> = chain, nonce: ByteArray = NONCE): SystemAttestationChainResult =
        verifier.inspect(AttestationExtensionParser().parse(certs, nonce))
}

private fun certificate(
    subject: SigningKey,
    issuer: SigningKey,
    ca: Boolean? = true,
    pathLength: Int? = null,
    usage: Int? = KeyUsage.keyCertSign,
    attestation: Boolean = false,
    provisioning: Boolean = false,
): X509Certificate {
    val algorithm = AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)
    val extensions = mutableListOf<Extension>()
    if (ca != null) extensions += Extension(Extension.basicConstraints, true,
        DEROctetString((if (ca && pathLength != null) BasicConstraints(pathLength) else BasicConstraints(ca)).encoded))
    if (usage != null) extensions += Extension(Extension.keyUsage, true, DEROctetString(KeyUsage(usage).encoded))
    if (attestation) extensions += Extension(ASN1ObjectIdentifier(ATTESTATION_OID), false, DEROctetString(DERSequence(arrayOf<ASN1Encodable>(
        ASN1Integer(100), ASN1Enumerated(1), ASN1Integer(100), ASN1Enumerated(1),
        DEROctetString(NONCE), DEROctetString(byteArrayOf()), DERSequence(), DERSequence(),
    )).encoded))
    if (provisioning) extensions += Extension(ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30"), false, DEROctetString(byteArrayOf(0xa0.toByte())))
    val tbs = V3TBSCertificateGenerator().apply {
        setSerialNumber(ASN1Integer(BigInteger.valueOf(System.nanoTime()).abs()))
        setSignature(algorithm)
        setIssuer(X500Name(issuer.name))
        setStartDate(Time(Date(0)))
        setEndDate(Time(Date(4_102_444_800_000L)))
        setSubject(X500Name(subject.name))
        setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(subject.keys.public.encoded))
        setExtensions(Extensions(extensions.toTypedArray()))
    }.generateTBSCertificate()
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(issuer.keys.private)
        update(tbs.encoded)
        sign()
    }
    val encoded = DERSequence(arrayOf<ASN1Encodable>(tbs, algorithm, DERBitString(signature))).encoded
    return encoded.inputStream().use { CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate }
}

private fun ByteArray.sha256(): String = MessageDigest.getInstance("SHA-256")
    .digest(this).joinToString("") { "%02x".format(it) }
