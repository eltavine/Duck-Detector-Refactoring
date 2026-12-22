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
import android.security.KeyStoreException
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore

class UpdateSubcomponentProbe {

    fun inspect(useStrongBox: Boolean = false): UpdateSubcomponentResult {
        val alias = "duck_update_sub_${System.nanoTime()}"
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return runCatching {
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            ).setDigests(KeyProperties.DIGEST_SHA256)
            if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            val generator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC,
                "AndroidKeyStore",
            )
            generator.initialize(builder.build())
            generator.generateKeyPair()
            val key = keyStore.getKey(alias, null)
            val chain = keyStore.getCertificateChain(alias)
            if (key == null || chain.isNullOrEmpty()) {
                return UpdateSubcomponentResult.notCompleted(
                    "Generated key but could not read key material back for update probe.",
                )
            }
            try {
                keyStore.setKeyEntry(alias, key, null, chain)
                UpdateSubcomponentResult(
                    updateSucceeded = true,
                    keyNotFoundStyleFailure = false,
                    detail = "setKeyEntry completed without an updateSubcomponent anomaly.",
                )
            } catch (throwable: Throwable) {
                classifySetKeyEntryFailure(throwable)
            }
        }.getOrElse { throwable ->
            UpdateSubcomponentResult.notCompleted(throwable.message ?: "Update subcomponent probe did not complete.")
        }.also {
            runCatching { keyStore.deleteEntry(alias) }
        }
    }

    internal fun classifySetKeyEntryFailure(
        throwable: Throwable,
        apiLevel: Int = Build.VERSION.SDK_INT,
        numericErrorCodeExtractor: (Throwable) -> Int? = ::extractKeyStoreErrorCode,
    ): UpdateSubcomponentResult {
        if (apiLevel < Build.VERSION_CODES.TIRAMISU) {
            val message = throwable.message.orEmpty().ifBlank { "setKeyEntry failed before API 33." }
            return UpdateSubcomponentResult.notCompleted(
                "Typed KeyStoreException error codes require Android 13+: $message",
            )
        }
        val errorCode = numericErrorCodeExtractor(throwable)
            ?: return UpdateSubcomponentResult.notCompleted(
                throwable.message.orEmpty().ifBlank {
                    "setKeyEntry failed without a typed KeyStoreException."
                },
            )
        val keyNotFound = errorCode == ERROR_KEY_DOES_NOT_EXIST
        val message = throwable.message.orEmpty().ifBlank {
            "setKeyEntry failed with KeyStoreException numericErrorCode=$errorCode."
        }
        return UpdateSubcomponentResult(
            updateSucceeded = false,
            keyNotFoundStyleFailure = keyNotFound,
            detail = message,
        )
    }

    private fun extractKeyStoreErrorCode(throwable: Throwable): Int? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return null
        }
        var current: Throwable? = throwable
        repeat(MAX_CAUSE_DEPTH) {
            val cause = current ?: return null
            if (cause is KeyStoreException) {
                return cause.numericErrorCode
            }
            current = cause.cause
        }
        return null
    }

    companion object {
        // Matches android.security.KeyStoreException.ERROR_KEY_DOES_NOT_EXIST (API 33+).
        internal const val ERROR_KEY_DOES_NOT_EXIST: Int = 6
        private const val MAX_CAUSE_DEPTH: Int = 8
    }
}

data class UpdateSubcomponentResult(
    val executed: Boolean = true,
    val updateSucceeded: Boolean,
    val keyNotFoundStyleFailure: Boolean,
    val probeError: String? = null,
    val detail: String,
) {
    companion object {
        /** setKeyEntry was never attempted, so there is no update-path behaviour to judge. */
        fun notCompleted(reason: String) = UpdateSubcomponentResult(
            executed = false,
            updateSucceeded = false,
            keyNotFoundStyleFailure = false,
            probeError = reason,
            detail = reason,
        )
    }
}
