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

import android.os.Build
import com.eltavine.duckdetector.capability.attestation.data.AndroidKeyStoreTools
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale

class LegacyKeystorePathProbe {

    private val certificateFactory = CertificateFactory.getInstance("X.509")
    private val privateClient = LegacyKeystore1PrivateBinderClient()

    fun inspect(): LegacyKeystorePathResult {
        if (Build.VERSION.SDK_INT !in Build.VERSION_CODES.M until Build.VERSION_CODES.S) {
            return LegacyKeystorePathResult(executed = false, detail = "Legacy Keystore1 path not applicable.")
        }
        val alias = "duck_legacy_path_${System.nanoTime()}"
        var createdKeyStore: KeyStore? = null
        return runCatching {
            // Resolve the real remote Binder before global ServiceManager
            // interception so this independent query cannot route through
            // our own temporary BinderProxy.
            val originalBinder = privateClient.lookupBinder()
            val hookInstalled = KeystoreBinderCaptureHook.installHook()
            // The original bootstrap failure remains a failure, but it
            // must not prevent independent read-only raw Binder comparison.
            if (hookInstalled) KeystoreBinderCaptureHook.resetCaptures()
            // NativeTest installs its proxy BEFORE constructing/loading
            // AndroidKeyStore. Loading first may permanently retain the
            // pre-hook service and produce a bogus missing-leaf failure.
            val keyStore = AndroidKeyStoreTools.loadKeyStore()
            createdKeyStore = keyStore
            AndroidKeyStoreTools.generateSigningEcKey(
                keyStore = keyStore,
                alias = alias,
                subject = "CN=DuckDetector Legacy Path, O=Eltavine",
                useStrongBox = false,
                // KeyGenParameterSpec.setAttestationChallenge arrived in
                // Android 7.0 (API 24). On API 23, Keystore1 can still
                // generate/sign a key; do not fail before Binder capture.
                challenge = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    "duck_legacy_path".encodeToByteArray()
                } else null,
            )
            // NativeTest generateKey() signs with the freshly generated key
            // before comparing its intercepted Binder certificate material.
            val privateKey = AndroidKeyStoreTools.readPrivateKey(keyStore, alias)
                ?: error("Legacy Keystore1 generated a key without a readable signing key.")
            AndroidKeyStoreTools.signData(privateKey, "duck_legacy_path".encodeToByteArray())
            val keystoreChain = AndroidKeyStoreTools.readCertificateChain(keyStore, alias)
            // An independent, private AIDL get() does not rely on
            // AndroidKeyStoreSpi using the temporary ServiceManager proxy.
            val direct = privateClient.inspect(alias, originalBinder)
            val javaDer = keystoreChain.map(X509Certificate::getEncoded)
            val directChain = if (direct.coverageComplete) {
                buildLegacyFullChain(direct.user, direct.ca)
            } else emptyList()
            val directCompared = directChain.isNotEmpty() && javaDer.isNotEmpty()
            val directMismatch = directCompared && !chainsEqualDer(javaDer, directChain)
            val userCert = KeystoreBinderCaptureHook.getLegacyKeystoreBlob("USRCERT_$alias")
            val caCert = KeystoreBinderCaptureHook.getLegacyKeystoreBlob("CACERT_$alias")
            val userRead = KeystoreBinderCaptureHook.legacyReply("USRCERT_$alias") != null
            val caRead = KeystoreBinderCaptureHook.legacyReply("CACERT_$alias") != null
            // NativeTest treats a generated key whose intercepted get() calls
            // yielded neither USRCERT nor CACERT as a positive anomaly. Missing
            // chain material is not a successful negative (or silent INFO).
            val hookLeafMissing = hookInstalled && keystoreChain.isNotEmpty() &&
                userCert == null && caCert == null
            val legacyChain = if (userRead || caRead) buildLegacyFullChain(userCert, caCert)
                              else emptyList()
            val leafDiffers = userCert != null && keystoreChain.firstOrNull()?.encoded?.let { !it.contentEquals(userCert) } == true
            val previousChainDiffers = BinderCertificateMaterial.previousChainDiffers(
                keystoreChain.map(X509Certificate::getEncoded),
                KeystoreBinderCaptureHook.CertificateReply(userCert ?: caCert, caCert),
            )
            val chainMatches = when {
                keystoreChain.isEmpty() || legacyChain.isEmpty() -> false
                else -> chainsEqualDer(keystoreChain.map(X509Certificate::getEncoded), legacyChain)
            }
            LegacyKeystorePathResult(
                executed = true,
                hookInstalled = hookInstalled,
                hookInstallFailed = !hookInstalled,
                userCertCaptured = userCert != null,
                caCertCaptured = caCert != null,
                legacyMaterialAvailable = legacyChain.isNotEmpty() && keystoreChain.isNotEmpty(),
                hookLeafMissing = hookLeafMissing,
                hookCaptureObserved = userRead || caRead,
                suspiciousLeafIssuerSpki = keystoreChain.size >= 2 &&
                    keystoreChain[0].publicKey.encoded.contentEquals(keystoreChain[1].publicKey.encoded),
                certificateChainTooShort = keystoreChain.size < 2,
                chainMatches = chainMatches,
                leafDiffers = leafDiffers,
                previousChainDiffers = previousChainDiffers,
                legacyChainLength = legacyChain.size,
                privateBinderAvailable = directCompared,
                privateBinderChainMismatch = directMismatch,
                privateBinderFailure = direct.reason,
                detail = buildString {
                    append("hookInstalled=")
                    append(hookInstalled)
                    append(", userCertCaptured=")
                    append(userCert != null)
                    append(", caCertCaptured=")
                    append(caCert != null)
                    append(", hookCaptureObserved=")
                    append(userRead || caRead)
                    append(", hookLeafMissing=")
                    append(hookLeafMissing)
                    append(", legacyChainLength=")
                    append(legacyChain.size)
                    append(", leafDiffers=$leafDiffers, previousChainDiffers=$previousChainDiffers")
                    append(", chainMatches=")
                    append(chainMatches)
                    append(", privateBinderAvailable=")
                    append(directCompared)
                    append(", privateBinderMismatch=")
                    append(directMismatch)
                    append(", privateBinderCoverage=")
                    append(direct.coverageComplete)
                    if (direct.reason != null) {
                        append(", privateBinderFailure=")
                        append(direct.reason)
                    }
                    if (legacyChain.isNotEmpty() && keystoreChain.isNotEmpty() && !chainMatches) {
                        append(", mismatch=")
                        append(describeChainMismatch(keystoreChain.map(X509Certificate::getEncoded), legacyChain))
                    }
                },
            )
        }.getOrElse { throwable ->
            LegacyKeystorePathResult(
                executed = true,
                executionFailed = true,
                detail = throwable.message ?: "Legacy keystore path probe failed.",
            )
        }.also {
            createdKeyStore?.let { AndroidKeyStoreTools.safeDelete(it, alias) }
            KeystoreBinderCaptureHook.restore()
        }
    }

    private fun buildLegacyFullChain(userCert: ByteArray?, caCert: ByteArray?): List<ByteArray> =
        BinderCertificateMaterial.parseLegacyKeystore1(userCert, caCert)

    private fun chainsEqualDer(left: List<ByteArray>, right: List<ByteArray>): Boolean {
        return left.size == right.size && left.zip(right).all { (a, b) -> a.contentEquals(b) }
    }

    private fun describeChainMismatch(keystoreChain: List<ByteArray>, legacyChain: List<ByteArray>): String {
        val min = minOf(keystoreChain.size, legacyChain.size)
        for (index in 0 until min) {
            if (!keystoreChain[index].contentEquals(legacyChain[index])) {
                return "mismatchIndex=$index keystoreSerial=${tryGetSerialHex(keystoreChain[index])} legacySerial=${tryGetSerialHex(legacyChain[index])}"
            }
        }
        return if (keystoreChain.size != legacyChain.size) {
            "lengthMismatch keystore=${keystoreChain.size} legacy=${legacyChain.size}"
        } else {
            "unknown"
        }
    }

    private fun tryGetSerialHex(certDer: ByteArray): String {
        return runCatching {
            val certificate = certificateFactory.generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
            certificate.serialNumber.toString(16).lowercase(Locale.US)
        }.getOrDefault("parse_failed")
    }
}

data class LegacyKeystorePathResult(
    val executed: Boolean,
    val hookInstalled: Boolean = false,
    val userCertCaptured: Boolean = false,
    val caCertCaptured: Boolean = false,
    val legacyMaterialAvailable: Boolean = false,
    val chainMatches: Boolean = false,
    val legacyChainLength: Int = 0,
    val suspiciousLeafIssuerSpki: Boolean = false,
    val certificateChainTooShort: Boolean = false,
    val detail: String,
    val hookInstallFailed: Boolean = false,
    val hookLeafMissing: Boolean = false,
    val hookCaptureObserved: Boolean = false,
    val executionFailed: Boolean = false,
    val leafDiffers: Boolean = false,
    val previousChainDiffers: Boolean = false,
    val privateBinderAvailable: Boolean = false,
    val privateBinderChainMismatch: Boolean = false,
    val privateBinderFailure: String? = null,
)
