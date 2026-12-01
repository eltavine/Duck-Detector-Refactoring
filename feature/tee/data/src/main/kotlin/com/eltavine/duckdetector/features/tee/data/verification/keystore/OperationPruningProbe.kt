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

import com.eltavine.duckdetector.core.platform.PlatformFailureName
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature

class OperationPruningProbe {

    fun inspect(useStrongBox: Boolean = false): OperationPruningResult {
        val alias = "duck_prune_${System.nanoTime()}"
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return runCatching {
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            )
                .setDigests(KeyProperties.DIGEST_SHA256)
            if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            val generator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC,
                "AndroidKeyStore",
            )
            generator.initialize(builder.build())
            generator.generateKeyPair()
            val privateKey = keyStore.getKey(alias, null) as? PrivateKey
                ?: return@runCatching OperationPruningResult(
                    suspicious = false,
                    operationsCreated = 0,
                    invalidatedOperations = 0,
                    detail = "Could not read private key for pruning probe.",
                )
            val signatures = mutableListOf<Signature>()
            var creationError: String? = null
            for (index in 0 until 18) {
                try {
                    val signature = Signature.getInstance("SHA256withECDSA")
                    signature.initSign(privateKey)
                    signature.update("duck_prune_$index".encodeToByteArray())
                    signatures.add(signature)
                } catch (e: Exception) {
                    creationError = PlatformFailureName.of(e)
                    break
                }
            }
            val failures = mutableListOf<Int>()
            val successes = mutableListOf<Int>()
            signatures.forEachIndexed { index, signature ->
                runCatching { signature.sign() }
                    .onSuccess { successes.add(index) }
                    .onFailure { failures.add(index) }
            }
            OperationPruningResult(
                suspicious = signatures.size >= 18 && failures.isEmpty(),
                operationsCreated = signatures.size,
                invalidatedOperations = failures.size,
                detail = "Completed indices=$successes; failed indices=$failures; creation error=${creationError ?: "none"}. " +
                    "No invalidation after 18 created operations retains the existing suspicious observation; capacity and order alone do not prove a violation.",
            )
        }.getOrElse { throwable ->
            OperationPruningResult(
                suspicious = false,
                operationsCreated = 0,
                invalidatedOperations = 0,
                detail = throwable.message ?: "Operation pruning probe failed.",
            )
        }.also {
            runCatching { keyStore.deleteEntry(alias) }
        }
    }
}

data class OperationPruningResult(
    val suspicious: Boolean,
    val operationsCreated: Int,
    val invalidatedOperations: Int,
    val detail: String,
)
