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

package com.eltavine.duckdetector.features.tee.data.verification.strongbox

import java.math.BigInteger
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class StrongBoxCertificateChainTest {
    @Test
    fun `a factory StrongBox chain does not require RKP`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "StrongBox issuer", attestation = true),
                certificate("StrongBox issuer", "root", pathLength = 0),
                certificate("root", "root"),
            ),
        )

        assertNull(assessment.hardFailure)
        assertNull(assessment.warning)
    }

    @Test
    fun `an extra intermediate exceeds a path length zero issuer`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "inserted", attestation = true),
                certificate("inserted", "StrongBox issuer", pathLength = 0),
                certificate("StrongBox issuer", "root", pathLength = 0),
                certificate("root", "root"),
            ),
        )

        assertTrue(assessment.hardFailure.orEmpty().contains("certificate 3 allowed pathLenConstraint=0"))
        assertTrue(assessment.hardFailure.orEmpty().contains("1 non-self-issued intermediate CA"))
        assertNull(assessment.warning)
    }

    @Test
    fun `a path length one issuer permits one intermediate`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "intermediate", attestation = true),
                certificate("intermediate", "StrongBox issuer", pathLength = 0),
                certificate("StrongBox issuer", "root", pathLength = 1),
                certificate("root", "root"),
            ),
        )

        assertNull(assessment.hardFailure)
    }

    @Test
    fun `self issued rollover certificates do not consume path length`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "StrongBox issuer", attestation = true),
                certificate("StrongBox issuer", "StrongBox issuer", pathLength = 0),
                certificate("StrongBox issuer", "root", pathLength = 0),
                certificate("root", "root"),
            ),
        )

        assertNull(assessment.hardFailure)
    }

    @Test
    fun `the target attestation CA does not consume path length`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("attest key", "StrongBox issuer", pathLength = 0, attestation = true),
                certificate("StrongBox issuer", "root", pathLength = 0),
                certificate("root", "root"),
            ),
        )

        assertNull(assessment.hardFailure)
    }

    @Test
    fun `the trust anchor certificate constraints are not path constraints`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "intermediate", attestation = true),
                certificate("intermediate", "StrongBox issuer", pathLength = 0),
                certificate("StrongBox issuer", "root", pathLength = 1),
                certificate("root", "root", pathLength = 0, keyCertSign = false),
            ),
        )

        assertNull(assessment.hardFailure)
    }

    @Test
    fun `an issuer needs CA basic constraints`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "StrongBox issuer", attestation = true),
                certificate("StrongBox issuer", "root"),
                certificate("root", "root"),
            ),
        )

        assertTrue(assessment.hardFailure.orEmpty().contains("without CA BasicConstraints"))
    }

    @Test
    fun `an explicit key usage must permit certificate signing`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "StrongBox issuer", attestation = true),
                certificate("StrongBox issuer", "root", pathLength = 0, keyCertSign = false),
                certificate("root", "root"),
            ),
        )

        assertTrue(assessment.hardFailure.orEmpty().contains("without keyCertSign permission"))
    }

    @Test
    fun `keyCertSign permission allows a CA issuer`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "StrongBox issuer", attestation = true),
                certificate("StrongBox issuer", "root", pathLength = 0, keyCertSign = true),
                certificate("root", "root"),
            ),
        )

        assertNull(assessment.hardFailure)
    }

    @Test
    fun `RKP provisioning info adjacent to attestation is consistent`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "StrongBox issuer", attestation = true),
                certificate("StrongBox issuer", "root", pathLength = 0, provisioning = true),
                certificate("root", "root"),
            ),
        )

        assertNull(assessment.hardFailure)
    }

    @Test
    fun `an extra intermediate separates RKP provisioning info from attestation`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "inserted", attestation = true),
                certificate("inserted", "StrongBox issuer", pathLength = 0),
                certificate("StrongBox issuer", "root", pathLength = 1, provisioning = true),
                certificate("root", "root"),
            ),
        )

        assertTrue(assessment.hardFailure.orEmpty().contains("not adjacent to the root-nearest attestation"))
    }

    @Test
    fun `the root nearest attestation extension is used with a custom attestation key`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "attest key", attestation = true),
                certificate("attest key", "StrongBox issuer", pathLength = 0, attestation = true),
                certificate("StrongBox issuer", "root", pathLength = 1, provisioning = true),
                certificate("root", "root"),
            ),
        )

        assertNull(assessment.hardFailure)
    }

    @Test
    fun `RKP provisioning info with no attestation extension is inconsistent`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "StrongBox issuer"),
                certificate("StrongBox issuer", "root", pathLength = 0, provisioning = true),
                certificate("root", "root"),
            ),
        )

        assertTrue(assessment.hardFailure.orEmpty().contains("not adjacent to the root-nearest attestation"))
    }

    @Test
    fun `a structurally valid TEE issuer chain is not a StrongBox chain`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "issuer,O=TEE", attestation = true),
                certificate("issuer,O=TEE", "root", pathLength = 0),
                certificate("root", "root"),
            ),
        )

        assertTrue(assessment.hardFailure.orEmpty().contains("no intermediate certificate subject containing StrongBox"))
        assertNull(assessment.warning)
    }

    @Test
    fun `valid RKP adjacency does not make a TEE issuer a StrongBox issuer`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "issuer,O=TEE", attestation = true),
                certificate("issuer,O=TEE", "root", pathLength = 0, provisioning = true),
                certificate("root", "root"),
            ),
        )

        assertTrue(assessment.hardFailure.orEmpty().contains("no intermediate certificate subject containing StrongBox"))
    }

    @Test
    fun `a StrongBox intermediate subject marker is case insensitive and can be in CN`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("target", "Android sTrOnGbOx", attestation = true),
                certificate("Android sTrOnGbOx", "root", pathLength = 0),
                certificate("root", "root"),
            ),
        )

        assertNull(assessment.hardFailure)
        assertNull(assessment.warning)
    }

    @Test
    fun `StrongBox markers only in the leaf and root do not identify an intermediate`() {
        val assessment = assessStrongBoxCertificateChain(
            listOf(
                certificate("StrongBox target", "issuer,O=TEE", attestation = true),
                certificate("issuer,O=TEE", "StrongBox root", pathLength = 0),
                certificate("StrongBox root", "StrongBox root"),
            ),
        )

        assertTrue(assessment.hardFailure.orEmpty().contains("no intermediate certificate subject containing StrongBox"))
    }

    @Test
    fun `missing and incomplete chains are unavailable instead of violations`() {
        listOf(emptyList(), listOf(certificate("target", "StrongBox issuer"))).forEach { chain ->
            val assessment = assessStrongBoxCertificateChain(chain)

            assertNull(assessment.hardFailure)
            assertTrue(assessment.warning.orEmpty().contains("unavailable or incomplete"))
        }
    }
}

private fun certificate(
    subject: String,
    issuer: String,
    pathLength: Int = -1,
    keyCertSign: Boolean? = null,
    attestation: Boolean = false,
    provisioning: Boolean = false,
): X509Certificate = StrongBoxChainCertificate(
    X500Principal("CN=$subject"),
    X500Principal("CN=$issuer"),
    pathLength,
    keyCertSign,
    attestation,
    provisioning,
)

private class StrongBoxChainCertificate(
    private val subject: X500Principal,
    private val issuer: X500Principal,
    private val pathLength: Int,
    private val keyCertSign: Boolean?,
    private val attestation: Boolean,
    private val provisioning: Boolean,
) : X509Certificate() {
    override fun getBasicConstraints() = pathLength
    override fun getKeyUsage(): BooleanArray? = keyCertSign?.let { allowed ->
        BooleanArray(9).also { it[5] = allowed }
    }
    override fun getSubjectX500Principal() = subject
    override fun getIssuerX500Principal() = issuer
    override fun getExtensionValue(oid: String?): ByteArray? = when {
        oid == "1.3.6.1.4.1.11129.2.1.17" && attestation -> byteArrayOf(0x30, 0x00)
        oid == "1.3.6.1.4.1.11129.2.1.30" && provisioning -> byteArrayOf(0x30, 0x00)
        else -> null
    }
    override fun getEncoded() = byteArrayOf()
    override fun verify(key: PublicKey?) = Unit
    override fun verify(key: PublicKey?, provider: String?) = Unit
    override fun toString() = "StrongBoxChainCertificate"
    override fun getPublicKey(): PublicKey = error("Not used by constraint analysis")
    override fun checkValidity() = Unit
    override fun checkValidity(date: Date?) = Unit
    override fun getVersion() = 3
    override fun getSerialNumber() = BigInteger.ONE
    override fun getIssuerDN() = issuer
    override fun getSubjectDN() = subject
    override fun getNotBefore() = Date(0)
    override fun getNotAfter() = Date(86_400_000)
    override fun getTBSCertificate() = byteArrayOf()
    override fun getSignature() = byteArrayOf()
    override fun getSigAlgName() = "NONE"
    override fun getSigAlgOID() = "1.2.3"
    override fun getSigAlgParams(): ByteArray? = null
    override fun getIssuerUniqueID(): BooleanArray? = null
    override fun getSubjectUniqueID(): BooleanArray? = null
    override fun getCriticalExtensionOIDs(): MutableSet<String>? = null
    override fun getNonCriticalExtensionOIDs(): MutableSet<String>? = null
    override fun hasUnsupportedCriticalExtension() = false
}
