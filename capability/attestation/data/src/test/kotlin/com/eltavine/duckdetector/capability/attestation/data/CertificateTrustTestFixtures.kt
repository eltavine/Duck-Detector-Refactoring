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

import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.Principal
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal

internal const val TEST_PROVISIONING_INFO_OID = "1.3.6.1.4.1.11129.2.1.30"
internal const val TEST_LEGACY_GOOGLE_ROOT_SUBJECT = "2.5.4.5=f92009e853b6b045"

internal fun parseTestPemCertificate(pem: String): X509Certificate {
    val certFactory = CertificateFactory.getInstance("X.509")
    return ByteArrayInputStream(pem.toByteArray(StandardCharsets.UTF_8))
        .use { certFactory.generateCertificate(it) as X509Certificate }
}

internal class StubX509Certificate(
    subject: X500Principal,
    issuer: X500Principal,
    private val publicKeyBytes: ByteArray = byteArrayOf(9, 8, 7),
    private val extensions: Map<String, ByteArray> = emptyMap(),
    private val validityError: Exception? = null,
    private val verifyError: Exception? = null,
    private val basicConstraintsValue: Int = -1,
    private val keyUsageValue: BooleanArray? = null,
    private val constraintError: Exception? = null,
) : X509Certificate() {

    constructor(
        subject: String,
        issuer: String,
        publicKeyBytes: ByteArray = byteArrayOf(9, 8, 7),
        extensions: Map<String, ByteArray> = emptyMap(),
        validityError: Exception? = null,
        verifyError: Exception? = null,
        basicConstraintsValue: Int = -1,
        keyUsageValue: BooleanArray? = null,
        constraintError: Exception? = null,
    ) : this(
        subject = X500Principal(subject),
        issuer = X500Principal(issuer),
        publicKeyBytes = publicKeyBytes,
        extensions = extensions,
        validityError = validityError,
        verifyError = verifyError,
        basicConstraintsValue = basicConstraintsValue,
        keyUsageValue = keyUsageValue,
        constraintError = constraintError,
    )

    private val subjectPrincipal = subject
    var verificationCalls: Int = 0
        private set
    private val issuerPrincipal = issuer
    private val key = object : PublicKey {
        override fun getAlgorithm(): String = "RSA"
        override fun getFormat(): String = "X.509"
        override fun getEncoded(): ByteArray = publicKeyBytes
    }

    override fun checkValidity() {
        validityError?.let { throw it }
    }

    override fun checkValidity(date: Date?) {
        validityError?.let { throw it }
    }

    override fun verify(key: PublicKey?) {
        verificationCalls++
        verifyError?.let { throw it }
    }

    override fun verify(key: PublicKey?, sigProvider: String?) {
        verify(key)
    }

    override fun getExtensionValue(oid: String?): ByteArray? = extensions[oid]
    override fun getSubjectX500Principal(): X500Principal = subjectPrincipal
    override fun getIssuerX500Principal(): X500Principal = issuerPrincipal
    override fun getSubjectDN(): Principal = subjectPrincipal
    override fun getIssuerDN(): Principal = issuerPrincipal
    override fun getPublicKey(): PublicKey = key
    override fun getEncoded(): ByteArray = publicKeyBytes
    override fun getVersion(): Int = 3
    override fun getSerialNumber(): BigInteger = BigInteger.ONE
    override fun getNotBefore(): Date = Date(0L)
    override fun getNotAfter(): Date = Date(86_400_000L)
    override fun getTBSCertificate(): ByteArray = ByteArray(0)
    override fun getSignature(): ByteArray = ByteArray(0)
    override fun getSigAlgName(): String = "SHA256withRSA"
    override fun getSigAlgOID(): String = "1.2.840.113549.1.1.11"
    override fun getSigAlgParams(): ByteArray? = null
    override fun getIssuerUniqueID(): BooleanArray? = null
    override fun getSubjectUniqueID(): BooleanArray? = null
    override fun getKeyUsage(): BooleanArray? = keyUsageValue
    override fun getBasicConstraints(): Int {
        constraintError?.let { throw it }
        return basicConstraintsValue
    }
    override fun getCriticalExtensionOIDs(): MutableSet<String>? = null
    override fun getNonCriticalExtensionOIDs(): MutableSet<String>? = null
    override fun hasUnsupportedCriticalExtension(): Boolean = false
    override fun toString(): String = "StubX509Certificate($subjectPrincipal)"
}

internal val BUNDLED_LEGACY_GOOGLE_ROOT_PEM: String = """
    -----BEGIN CERTIFICATE-----
    MIIFHDCCAwSgAwIBAgIJAPHBcqaZ6vUdMA0GCSqGSIb3DQEBCwUAMBsxGTAXBgNV
    BAUTEGY5MjAwOWU4NTNiNmIwNDUwHhcNMjIwMzIwMTgwNzQ4WhcNNDIwMzE1MTgw
    NzQ4WjAbMRkwFwYDVQQFExBmOTIwMDllODUzYjZiMDQ1MIICIjANBgkqhkiG9w0B
    AQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdS
    Sxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7
    tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggj
    nar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGq
    C4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQ
    oVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+O
    JtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/Eg
    sTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRi
    igHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+M
    RPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9E
    aDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5Um
    AGMCAwEAAaNjMGEwHQYDVR0OBBYEFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMB8GA1Ud
    IwQYMBaAFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMA8GA1UdEwEB/wQFMAMBAf8wDgYD
    VR0PAQH/BAQDAgIEMA0GCSqGSIb3DQEBCwUAA4ICAQB8cMqTllHc8U+qCrOlg3H7
    174lmaCsbo/bJ0C17JEgMLb4kvrqsXZs01U3mB/qABg/1t5Pd5AORHARs1hhqGIC
    W/nKMav574f9rZN4PC2ZlufGXb7sIdJpGiO9ctRhiLuYuly10JccUZGEHpHSYM2G
    tkgYbZba6lsCPYAAP83cyDV+1aOkTf1RCp/lM0PKvmxYN10RYsK631jrleGdcdkx
    oSK//mSQbgcWnmAEZrzHoF1/0gso1HZgIn0YLzVhLSA/iXCX4QT2h3J5z3znluKG
    1nv8NQdxei2DIIhASWfu804CA96cQKTTlaae2fweqXjdN1/v2nqOhngNyz1361mF
    mr4XmaKH/ItTwOe72NI9ZcwS1lVaCvsIkTDCEXdm9rCNPAY10iTunIHFXRh+7KPz
    lHGewCq/8TOohBRn0/NNfh7uRslOSZ/xKbN9tMBtw37Z8d2vvnXq/YWdsm1+JLVw
    n6yYD/yacNJBlwpddla8eaVMjsF6nBnIgQOf9zKSe06nSTqvgwUHosgOECZJZ1Eu
    zbH4yswbt02tKtKEFhx+v+OTge/06V+jGsqTWLsfrOCNLuA8H++z+pUENmpqnnHo
    vaI47gC+TNpkgYGkkBT6B/m/U01BuOBBTzhIlMEZq9qkDWuM2cA5kW5V3FJUcfHn
    w1IdYIg2Wxg7yHcQZemFQg==
    -----END CERTIFICATE-----
""".trimIndent()

internal val BUNDLED_RKP_ECDSA_ROOT_PEM: String = """
    -----BEGIN CERTIFICATE-----
    MIICIjCCAaigAwIBAgIRAISp0Cl7DrWK5/8OgN52BgUwCgYIKoZIzj0EAwMwUjEc
    MBoGA1UEAwwTS2V5IEF0dGVzdGF0aW9uIENBMTEQMA4GA1UECwwHQW5kcm9pZDET
    MBEGA1UECgwKR29vZ2xlIExMQzELMAkGA1UEBhMCVVMwHhcNMjUwNzE3MjIzMjE4
    WhcNMzUwNzE1MjIzMjE4WjBSMRwwGgYDVQQDDBNLZXkgQXR0ZXN0YXRpb24gQ0Ex
    MRAwDgYDVQQLDAdBbmRyb2lkMRMwEQYDVQQKDApHb29nbGUgTExDMQswCQYDVQQG
    EwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABCPaI3FO3z5bBQo8cuiEas4HjqCt
    G/mLFfRT0MsIssPBEEU5Cfbt6sH5yOAxqEi5QagpU1yX4HwnGb7OtBYpDTB57uH5
    Eczm34A5FNijV3s0/f0UPl7zbJcTx6xwqMIRq6NCMEAwDwYDVR0TAQH/BAUwAwEB
    /zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFIyuyz7RkOb3NaBqQ5lZuA0QepA
    MAoGCCqGSM49BAMDA2gAMGUCMETfjPO/HwqReR2CS7p0ZWoD/LHs6hDi422opifH
    EUaYLxwGlT9SLdjkVpz0UUOR5wIxAIoGyxGKRHVTpqpGRFiJtQEOOTp/+s1GcxeY
    uR2zh/80lQyu9vAFCj6E4AXc+osmRg==
    -----END CERTIFICATE-----
""".trimIndent()
