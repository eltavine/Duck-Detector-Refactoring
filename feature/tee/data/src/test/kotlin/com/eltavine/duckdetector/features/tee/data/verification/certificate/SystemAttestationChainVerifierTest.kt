package com.eltavine.duckdetector.features.tee.data.verification.certificate

import com.eltavine.duckdetector.capability.attestation.data.AttestationExtensionParser
import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.data.AttestationRootMatcher
import com.eltavine.duckdetector.capability.attestation.data.CertificateTrustAnalyzer
import com.eltavine.duckdetector.features.tee.data.verification.rkp.RkpExtensionAnalyzer
import com.eltavine.duckdetector.features.tee.data.verification.crl.CrlStatusResult
import com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode
import com.eltavine.duckdetector.features.tee.domain.TeeNetworkState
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
        // Public fixtures from android/keyattestation d23d7f5, observed within their validity window.
        val roots = setOf(
            "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
            "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
        )
        for (name in listOf("factory-strongbox.pem", "factory-sony.pem", "rkp-legacy-root.pem", "rkp-2026-root.pem")) {
            val chain = loadChain(name)
            val verifier = SystemAttestationChainVerifier(CertificateTrustAnalyzer(AttestationRootMatcher {
                it.publicKey.encoded.sha256() in roots
            }, nowProvider = { Date(chain.maxOf { it.notBefore.time } + 1) }))
            val extension = ASN1OctetString.getInstance(chain.first().getExtensionValue(ATTESTATION_OID)).octets
            val nonce = ASN1OctetString.getInstance(ASN1Sequence.getInstance(extension).getObjectAt(4)).octets
            val result = verifier.inspect(AttestationExtensionParser().parse(chain, nonce))
            assertEquals("$name: ${result.detail}", true, result.verified)
            assertTrue(result.trust.chainSignatureValid)
            assertTrue(result.trust.googleRootMatched)
            assertEquals(if (name.startsWith("rkp")) AttestationIssuerKind.RKP else AttestationIssuerKind.FACTORY, result.issuerKind)
            if (result.issuerKind == AttestationIssuerKind.RKP) {
                val rkp = RkpExtensionAnalyzer().analyze(chain, result, cleanCrl)
                assertTrue("$name: ${rkp.provisioningInfoIssue}", rkp.serverSigned)
                assertTrue(rkp.provisioned)
            }
        }
    }

    @Test
    fun `public factory samples cover every newly confirmed issuer through the production catalog`() {
        // Public CC0 chains from GrapheneOS-Archive/AttestationSamples at
        // 725b805c00c83fa2de7fea81a05bfed9dee8a0a8; one per independently observed issuer.
        val fixtures = mapOf(
            "factory-strongbox-pixel3.pem" to TeeTier.STRONGBOX,
            "factory-strongbox-pixel4a.pem" to TeeTier.STRONGBOX,
            "factory-strongbox-pixel6pro.pem" to TeeTier.STRONGBOX,
            "factory-strongbox-sm-n970u.pem" to TeeTier.STRONGBOX,
            "factory-jkm-lx3.pem" to TeeTier.TEE,
        )
        val catalog = requireNotNull(javaClass.getResourceAsStream("/attestation/issuer-profiles.json"))
            .bufferedReader().use { org.json.JSONObject(it.readText()) }
        val entries = catalog.getJSONArray("issuers")
        val expected = buildSet {
            for (index in 0 until entries.length()) {
                val entry = entries.getJSONObject(index)
                val sources = entry.getJSONObject("evidence")
                if (sources.has("grapheneosStrongBox") ||
                    entry.optJSONArray("roleEvidence")?.let { urls ->
                        (0 until urls.length()).any { urls.getString(it).endsWith("/JKM-LX3") }
                    } == true
                ) {
                    add(entry.getString("rootSpkiSha256") to entry.getString("issuerSpkiSha256"))
                }
            }
        }
        assertEquals(5, expected.size)
        val observed = mutableSetOf<Pair<String, String>>()
        for ((name, tier) in fixtures) {
            val chain = loadChain(name)
            assertEquals(name, 4, chain.size)
            val historicalTime = Date(chain.maxOf { it.notBefore.time } + 1)
            assertTrue(name, chain.all { historicalTime.before(it.notAfter) })
            val trustAnalyzer = CertificateTrustAnalyzer(AttestationRootMatcher {
                it.publicKey.encoded.sha256() == "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae"
            }, nowProvider = { historicalTime })
            val snapshot = AttestationExtensionParser().parse(chain, "sample".toByteArray())
            assertEquals(name, tier, snapshot.tier)
            assertTrue(name, snapshot.challengeVerified)
            val result = SystemAttestationChainVerifier(trustAnalyzer).inspect(snapshot)
            assertTrue("$name: ${result.detail}", result.verified)
            assertEquals(name, AttestationIssuerKind.FACTORY, result.issuerKind)
            assertFalse(name, result.unsupportedIssuer)
            assertTrue(name, observed.add(requireNotNull(result.trust.rootFingerprint) to
                requireNotNull(result.issuerSpkiSha256)))
            val wrongChallenge = AttestationExtensionParser().parse(chain, byteArrayOf(0))
            assertFalse(name, SystemAttestationChainVerifier(trustAnalyzer).inspect(wrongChallenge).verified)
        }
        assertEquals(expected, observed)
    }

    @Test
    fun `issuer catalog loads unique authenticated roles and retains unclassified observations`() {
        val catalog = requireNotNull(javaClass.getResourceAsStream("/attestation/issuer-profiles.json"))
            .bufferedReader().use { org.json.JSONObject(it.readText()) }
        val entries = catalog.getJSONArray("issuers")
        val profiles = AttestationIssuerProfiles.known
        val active = profiles.associateBy { it.rootSpkiSha256 to it.issuerSpkiSha256 }
        assertEquals(profiles.size, active.size)
        assertTrue(profiles.size > 11)
        var unclassified = 0
        for (index in 0 until entries.length()) {
            val entry = entries.getJSONObject(index)
            val key = entry.getString("rootSpkiSha256") to entry.getString("issuerSpkiSha256")
            if (entry.isNull("kind")) {
                assertNull(active[key])
                unclassified++
            } else {
                assertEquals(AttestationIssuerKind.valueOf(entry.getString("kind")), active[key]?.kind)
            }
        }
        assertTrue(unclassified > 0)
        val reportedStrongBox = "8e2931e6d756a38bf845e19ce2c5afe51d9fdf9e9ff5f24ed9dc9375388d4cbf"
        val reportedMain = "096224ab3bfa02f0846f462b7ba641b61f439cb9f820f96dc9364483e4f84429"
        val reportedRoot = "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae"
        for (issuer in listOf(reportedMain, reportedStrongBox)) {
            assertEquals(AttestationIssuerKind.FACTORY, active[reportedRoot to issuer]?.kind)
            assertEquals(1, profiles.count { it.issuerSpkiSha256 == issuer })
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
                assertEquals(true, result.trust.authorization.verified)
                assertEquals(kind, result.issuerKind)
                assertEquals(false, result.verified)
                assertFalse(RkpExtensionAnalyzer().analyze(chain, result, cleanCrl).serverSigned)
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
        assertEquals(false, result.verified)
    }

    @Test
    fun `missing target attestation and mismatched challenge cannot become verified`() {
        val fixture = SignedChain()
        val noAttestation = listOf(certificate(fixture.target, fixture.ak)) + fixture.chain.drop(1)
        assertEquals(false, fixture.inspect(noAttestation).verified)
        assertEquals(false, fixture.inspect(nonce = byteArrayOf(99)).verified)
    }

    @Test
    fun `factory compatibility authorizes direct target signing but never another intermediate`() {
        val fixture = SignedChain(akCa = false, akUsage = KeyUsage.digitalSignature, issuerPathLength = 0)
        val normal = fixture.inspect()
        assertEquals(false, normal.trust.authorization.verified)
        assertEquals(true, normal.verified)
        val injected = SigningKey("CN=Injected CA")
        val attack = listOf(
            certificate(fixture.target, injected, attestation = true),
            certificate(injected, fixture.ak),
        ) + fixture.chain.drop(1)
        assertEquals(false, fixture.inspect(attack).verified)
        assertEquals(false,
            SignedChain(AttestationIssuerKind.RKP, akCa = false, akUsage = KeyUsage.digitalSignature).inspect().verified)
    }

    @Test
    fun `missing constraints and explicit upstream path violations remain invalid`() {
        assertEquals(false, SignedChain(akCa = null).inspect().verified)
        assertEquals(false,
            SignedChain(akCa = false, akUsage = KeyUsage.digitalSignature, issuerCa = null).inspect().verified)
        val result = SignedChain(issuerPathLength = 0).inspect()
        assertTrue(result.trust.chainSignatureValid)
        assertEquals(false, result.verified)
    }

    @Test
    fun `unknown authenticated prefixes never inherit an issuance role`() {
        val fixture = SignedChain()
        val verifier = SystemAttestationChainVerifier(fixture.trustAnalyzer, profiles = emptyList())
        val result = verifier.inspect(AttestationExtensionParser().parse(fixture.chain, NONCE))
        assertTrue(result.trust.chainSignatureValid)
        assertEquals(false, result.verified)
        assertNull(result.issuerKind)
        assertTrue(result.unsupportedIssuer)
        assertEquals(fixture.chain[fixture.chain.lastIndex - 1].publicKey.encoded.sha256(), result.issuerSpkiSha256)
        val mismatch = verifier.inspect(AttestationExtensionParser().parse(fixture.chain, byteArrayOf(99)))
        assertFalse(mismatch.verified)
        assertFalse(mismatch.unsupportedIssuer)
        assertTrue(mismatch.issues.any { it.contains("challenge", ignoreCase = true) })
        val invalid = SignedChain(issuerPathLength = 0)
        val invalidResult = SystemAttestationChainVerifier(invalid.trustAnalyzer, profiles = emptyList())
            .inspect(AttestationExtensionParser().parse(invalid.chain, NONCE))
        assertFalse(invalidResult.verified)
        assertFalse(invalidResult.unsupportedIssuer)
        assertTrue(invalidResult.issues.isNotEmpty())
    }

    @Test
    fun `expired and not yet valid chains cannot become verified`() {
        for (time in listOf(Date(-1), Date(4_102_444_800_001L))) {
            val result = SignedChain(now = time).inspect()
            assertTrue(result.trust.chainSignatureValid)
            assertFalse(result.verified)
            assertTrue(result.trust.enforcedValidityIssues.isNotEmpty())
        }
    }
}

internal fun loadChain(name: String): List<X509Certificate> =
    requireNotNull(SystemAttestationChainVerifierTest::class.java.getResourceAsStream("/attestation/$name")).use {
        CertificateFactory.getInstance("X.509").generateCertificates(it).map { cert -> cert as X509Certificate }
    }

private const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
private val NONCE = ByteArray(32) { it.toByte() }
private val cleanCrl = CrlStatusResult(TeeNetworkState(mode = TeeNetworkMode.INACTIVE, summary = "fixture"))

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
    now: Date = Date(),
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
    }, nowProvider = { now })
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
