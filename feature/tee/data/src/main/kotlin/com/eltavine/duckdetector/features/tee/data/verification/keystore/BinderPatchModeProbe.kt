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
import java.security.cert.X509Certificate

class BinderPatchModeProbe(
    private val binderClient: Keystore2PrivateBinderClient = Keystore2PrivateBinderClient(),
) {

    fun inspect(): BinderPatchModeResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return BinderPatchModeResult(
                executed = false,
                detail = "Binder patch-mode probe requires Android 12 or newer.",
            )
        }
        val alias = "duck_patch_mode_${System.nanoTime()}"
        var keyStore: java.security.KeyStore? = null
        var hookInstalled = false
        return runCatching {
            val anyHookInstalled = KeystoreBinderCaptureHook.installHook()
            hookInstalled = anyHookInstalled && KeystoreBinderCaptureHook.isKeystore2HookInstalled()
            if (!hookInstalled) {
                return@runCatching BinderPatchModeResult(
                    executed = true,
                    hookInstalled = false,
                    hookInstallFailed = !anyHookInstalled,
                    detail = if (anyHookInstalled) {
                        "Only Keystore1 was hooked; Keystore2 patch-mode capture is unavailable."
                    } else {
                        "Binder capture hook bootstrap failed before patch-mode probe."
                    },
                )
            }
            // NativeTest installs the interception before constructing AndroidKeyStore.
            val loadedKeyStore = AndroidKeyStoreTools.loadKeyStore()
            keyStore = loadedKeyStore
            KeystoreBinderCaptureHook.resetCaptures()
            AndroidKeyStoreTools.generateSigningEcKey(
                keyStore = loadedKeyStore,
                alias = alias,
                subject = "CN=DuckDetector Patch Mode, O=Eltavine",
                useStrongBox = false,
                challenge = "duck_patch_mode".encodeToByteArray(),
            )
            val generate = KeystoreBinderCaptureHook.generateReply(alias)
            val generateChain = BinderCertificateMaterial.parseReply(generate)
            val service = binderClient.getKeystoreService()
                ?: return@runCatching BinderPatchModeResult(
                    executed = true,
                    hookInstalled = true,
                    generateMaterialAvailable = generateChain.isNotEmpty(),
                    expectedMaterialMissing = generate?.leaf == null || generateChain.isEmpty(),
                    detail = "Keystore2 service interface was unavailable; generateKey capture length=${generateChain.size}.",
                )
            binderClient.getKeyEntryResponse(service, binderClient.createKeyDescriptor(alias))

            val entry = KeystoreBinderCaptureHook.entryReply(alias)
            val keyEntryChain = BinderCertificateMaterial.parseReply(entry)
            val generateLeaf = generate?.leaf
            val keyEntryLeaf = entry?.leaf

            val leafDiffers = when {
                generateLeaf == null || keyEntryLeaf == null -> false
                else -> !generateLeaf.contentEquals(keyEntryLeaf)
            }
            val chainDiffers = BinderCertificateMaterial.previousReplyDiffers(generate, entry) || when {
                generateChain.isEmpty() || keyEntryChain.isEmpty() -> false
                else -> !chainsEqualDer(generateChain, keyEntryChain)
            }

            BinderPatchModeResult(
                executed = true,
                hookInstalled = true,
                generateMaterialAvailable = generateChain.isNotEmpty(),
                keyEntryMaterialAvailable = keyEntryChain.isNotEmpty(),
                expectedMaterialMissing = generateLeaf == null || keyEntryLeaf == null || generateChain.isEmpty() || keyEntryChain.isEmpty(),
                leafDiffers = leafDiffers,
                chainDiffers = chainDiffers,
                detail = "leafDiffers=$leafDiffers, chainDiffers=$chainDiffers, generateChainLength=${generateChain.size}, keyEntryChainLength=${keyEntryChain.size}",
            )
        }.getOrElse { throwable ->
            BinderPatchModeResult(
                executed = true,
                hookInstalled = hookInstalled,
                executionFailed = true,
                detail = binderClient.describeThrowable(throwable),
            )
        }.also {
            keyStore?.let { store -> AndroidKeyStoreTools.safeDelete(store, alias) }
            KeystoreBinderCaptureHook.restore()
        }
    }

    private fun chainsEqualDer(left: List<ByteArray>, right: List<ByteArray>): Boolean {
        return left.size == right.size && left.zip(right).all { (a, b) -> a.contentEquals(b) }
    }
}

data class BinderPatchModeResult(
    val executed: Boolean,
    val hookInstalled: Boolean = false,
    val generateMaterialAvailable: Boolean = false,
    val keyEntryMaterialAvailable: Boolean = false,
    val leafDiffers: Boolean = false,
    val chainDiffers: Boolean = false,
    val detail: String,
    val hookInstallFailed: Boolean = false,
    val executionFailed: Boolean = false,
    val expectedMaterialMissing: Boolean = false,
)
