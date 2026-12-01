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

package com.eltavine.duckdetector.features.tee.data.verification.keystore

import java.io.File
import java.security.cert.CertificateFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BinderCertificateMaterialTest {
    private fun certificate(): ByteArray = File("src/main/res/raw/eltavine_marker_cert.pem").inputStream().use {
        CertificateFactory.getInstance("X.509").generateCertificate(it).encoded
    }

    @Test fun `leaf and ordered chain preserve repeated certs`() {
        val der = certificate()
        val parsed = BinderCertificateMaterial.parse(der, der + der)
        assertEquals(3, parsed.size)
        assertTrue(parsed.all { it.contentEquals(der) })
    }

    @Test fun `leaf survives malformed chain and read failure is not absent chain`() {
        val der = certificate()
        val unread = KeystoreBinderCaptureHook.CertificateReply(der, null, chainRead = false)
        assertTrue(BinderCertificateMaterial.parseReply(unread).isEmpty())
        assertEquals(1, BinderCertificateMaterial.parseReply(unread.copy(chainRead = true)).size)
        assertTrue(BinderCertificateMaterial.parseLeaf(der)!!.contentEquals(der))
        assertTrue(BinderCertificateMaterial.parse(der, byteArrayOf(1)).isEmpty())
        assertEquals(CertificateComparison.MISMATCH, mergeComparisons(listOf(
            CertificateComparison.MATCH, CertificateComparison.UNAVAILABLE, CertificateComparison.MISMATCH)))
    }

    @Test fun `missing leaf and malformed data cannot be compared`() {
        val der = certificate()
        assertTrue(BinderCertificateMaterial.parse(null, der).isEmpty())
        assertTrue(BinderCertificateMaterial.parse(der + byteArrayOf(0), null).isEmpty())
        assertTrue(BinderCertificateMaterial.parse(der, der + byteArrayOf(0)).isEmpty())
        assertTrue(BinderCertificateMaterial.parse(byteArrayOf(1, 2, 3), der).isEmpty())
    }
    @Test fun `raw historical comparison survives strict DER parse failure`() {
        val der = certificate()
        val first = KeystoreBinderCaptureHook.CertificateReply(der, null)
        val second = KeystoreBinderCaptureHook.CertificateReply(der + byteArrayOf(0), null)
        assertTrue(BinderCertificateMaterial.parseReply(second).isEmpty())
        assertTrue(BinderCertificateMaterial.previousReplyDiffers(first, second))
        assertTrue(BinderCertificateMaterial.previousChainDiffers(listOf(der), second))
    }

    @Test fun `legacy keystore1 CA-only fallback repeats first CA as leaf`() {
        val ca = certificate()
        val parsed = BinderCertificateMaterial.parseLegacyKeystore1(null, ca + ca)
        assertEquals(3, parsed.size)
        assertTrue(parsed.all { it.contentEquals(ca) })
    }

    @Test fun `legacy keystore1 user certificate remains preferred over CA-only fallback`() {
        val user = certificate()
        val parsed = BinderCertificateMaterial.parseLegacyKeystore1(user, user)
        assertEquals(2, parsed.size)
        assertTrue(parsed.all { it.contentEquals(user) })
        assertTrue(BinderCertificateMaterial.parseLegacyKeystore1(null, byteArrayOf(1, 2, 3)).isEmpty())
        assertTrue(BinderCertificateMaterial.parseLegacyKeystore1(null, null).isEmpty())
    }

}
