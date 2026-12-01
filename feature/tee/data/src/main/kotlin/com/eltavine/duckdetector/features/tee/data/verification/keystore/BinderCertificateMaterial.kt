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

import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** AndroidKeyStoreSpi concatenates leaf and ordered CA certificates, without deduplication. */
internal object BinderCertificateMaterial {
    // Preserve the pre-existing byte/partial-chain mismatch predicate independently
    // of strict DER coverage. A failed strict parse must not erase a prior positive.
    private fun previousChain(reply: KeystoreBinderCaptureHook.CertificateReply?): List<ByteArray> {
        if (reply == null || !reply.leafRead || !reply.chainRead) return emptyList()
        val leaf = reply.leaf ?: return emptyList()
        return buildList {
            add(leaf)
            val ca = reply.chain
            if (ca != null && ca.isNotEmpty()) runCatching {
                CertificateFactory.getInstance("X.509").generateCertificates(ByteArrayInputStream(ca))
                    .filterIsInstance<X509Certificate>().forEach { cert ->
                        val bytes = cert.encoded
                        if (none { it.contentEquals(bytes) }) add(bytes)
                    }
            }
        }
    }

    private fun differs(left: List<ByteArray>, right: List<ByteArray>): Boolean =
        left.isNotEmpty() && right.isNotEmpty() &&
            (left.size != right.size || left.zip(right).any { (a, b) -> !a.contentEquals(b) })

    fun previousChainDiffers(javaChain: List<ByteArray>, reply: KeystoreBinderCaptureHook.CertificateReply?): Boolean =
        differs(javaChain, previousChain(reply))

    fun previousReplyDiffers(left: KeystoreBinderCaptureHook.CertificateReply?, right: KeystoreBinderCaptureHook.CertificateReply?): Boolean =
        differs(previousChain(left), previousChain(right))

    /** NativeTest KeyAttestation.checkCertificate on Keystore1:
     * USRCERT_alias is preferred, otherwise CACERT_alias supplies the leaf;
     * the complete CA blob is then appended even when it contains that leaf.
     * Preserve this odd duplicated-leaf fallback instead of silently
     * declaring all CA-only legacy keys "unavailable".
     */
    fun parseLegacyKeystore1(userCertificate: ByteArray?, caCertificates: ByteArray?): List<ByteArray> {
        if (userCertificate != null) return parse(userCertificate, caCertificates)
        if (caCertificates == null || caCertificates.isEmpty()) return emptyList()
        return runCatching {
            val factory = CertificateFactory.getInstance("X.509")
            val leaf = factory.generateCertificate(ByteArrayInputStream(caCertificates)) as X509Certificate
            val stream = ByteArrayInputStream(caCertificates)
            val chain = factory.generateCertificates(stream).filterIsInstance<X509Certificate>()
            require(stream.available() == 0 && chain.isNotEmpty())
            val encoded = chain.map(X509Certificate::getEncoded)
            require(encoded.sumOf { it.size.toLong() } == caCertificates.size.toLong())
            require(encoded.first().contentEquals(leaf.encoded))
            buildList {
                add(leaf.encoded)
                addAll(encoded)
            }
        }.getOrDefault(emptyList())
    }

    fun parseLeaf(leaf: ByteArray?): ByteArray? = parse(leaf, null).firstOrNull()

    fun parseReply(reply: KeystoreBinderCaptureHook.CertificateReply?): List<ByteArray> =
        if (reply == null || !reply.leafRead || !reply.chainRead) emptyList()
        else parse(reply.leaf, reply.chain)

    fun parse(leaf: ByteArray?, chain: ByteArray?): List<ByteArray> {
        if (leaf == null || leaf.isEmpty()) return emptyList()
        return runCatching {
            val factory = CertificateFactory.getInstance("X.509")
            val input = ByteArrayInputStream(leaf)
            val cert = factory.generateCertificate(input) as X509Certificate
            require(input.available() == 0 && cert.encoded.contentEquals(leaf))
            buildList {
                add(cert.encoded)
                if (chain != null && chain.isNotEmpty()) {
                    val stream = ByteArrayInputStream(chain)
                    val certificates = factory.generateCertificates(stream)
                    require(certificates.isNotEmpty() && stream.available() == 0)
                    val encoded = certificates.map { (it as X509Certificate).encoded }
                    require(encoded.fold(0L) { sum, bytes -> sum + bytes.size } == chain.size.toLong())
                    var offset = 0
                    for (bytes in encoded) {
                        require(chain.copyOfRange(offset, offset + bytes.size).contentEquals(bytes))
                        offset += bytes.size
                        add(bytes)
                    }
                }
            }
        }.getOrDefault(emptyList())
    }
}
