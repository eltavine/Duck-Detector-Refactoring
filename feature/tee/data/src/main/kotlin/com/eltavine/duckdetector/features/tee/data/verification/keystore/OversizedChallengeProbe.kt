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

import com.eltavine.duckdetector.capability.attestation.data.AndroidKeyStoreTools
import java.security.KeyStore
import java.security.SecureRandom

class OversizedChallengeProbe {

    fun inspect(
        keyStore: KeyStore = AndroidKeyStoreTools.loadKeyStore(),
        useStrongBox: Boolean = false,
    ): OversizedChallengeResult {
        val acceptedSizes = mutableListOf<Int>()
        val rejectedSizes = mutableListOf<Int>()
        val unknownSizes = mutableListOf<Int>()
        val controlAlias = "duck_challenge_control_${System.nanoTime()}"
        val control = try {
            AndroidKeyStoreTools.generateAttestedEcChain(
                keyStore, controlAlias, ByteArray(32).also { SecureRandom().nextBytes(it) }, useStrongBox,
            ).isNotEmpty()
        } catch (_: Exception) {
            false
        } finally {
            AndroidKeyStoreTools.safeDelete(keyStore, controlAlias)
        }
        // The control qualifies negative evidence only; never suppress an accepted oversized input.
        for (size in CHALLENGE_SIZES) {
            val alias = "duck_long_challenge_${size}_${System.nanoTime()}"
            try {
                val challenge = ByteArray(size).also { SecureRandom().nextBytes(it) }
                val chain = AndroidKeyStoreTools.generateAttestedEcChain(keyStore, alias, challenge, useStrongBox)
                if (chain.isNotEmpty()) acceptedSizes.add(size) else unknownSizes.add(size)
            } catch (e: Exception) {
                if (control && isLengthRejection(e)) rejectedSizes.add(size) else unknownSizes.add(size)
            } finally {
                AndroidKeyStoreTools.safeDelete(keyStore, alias)
            }
        }
        return OversizedChallengeResult(
            acceptedOversizedChallenge = acceptedSizes.isNotEmpty(),
            acceptedSizes = acceptedSizes,
            attemptedSizes = CHALLENGE_SIZES,
            confirmedRejectedSizes = rejectedSizes,
            inconclusiveSizes = unknownSizes,
            detail = "Normal-length control=$control; accepted=$acceptedSizes, confirmed length rejection=$rejectedSizes, inconclusive=$unknownSizes.",
        )
    }

    private fun isLengthRejection(error: Throwable): Boolean {
        // Android 10–12 expose this class as a hidden platform API, not a
        // public SDK type. Avoid a direct class reference before API 33.
        ensureHiddenApiAccess()
        val exceptionClass = runCatching { loadClass("android.security.KeyStoreException") }.getOrNull()
            ?: return false
        return isRawLengthRejection(error, exceptionClass)
    }

    companion object {
        val CHALLENGE_SIZES: List<Int> = listOf(256, 512, 4096)

        internal fun isRawLengthRejection(error: Throwable, exceptionClass: Class<*>): Boolean {
            var current: Throwable? = error
            repeat(8) {
                val cause = current ?: return false
                if (exceptionClass.isInstance(cause)) {
                    // Use the raw Keymaster/KeyMint code, not a public category.
                    val code = runCatching {
                        exceptionClass.getMethod("getErrorCode").invoke(cause) as? Int
                    }.getOrNull()
                    return code == -21 // INVALID_INPUT_LENGTH
                }
                current = cause.cause
            }
            return false
        }
    }
}

data class OversizedChallengeResult(
    val executed: Boolean = true,
    val acceptedOversizedChallenge: Boolean,
    val acceptedSizes: List<Int> = emptyList(),
    val attemptedSizes: List<Int> = OversizedChallengeProbe.CHALLENGE_SIZES,
    val detail: String,
    val confirmedRejectedSizes: List<Int> = emptyList(),
    val inconclusiveSizes: List<Int> = emptyList(),
) {
    val acceptedLargestSize: Int?
        get() = acceptedSizes.maxOrNull()

    fun acceptedSizesLabel(): String {
        return acceptedSizes.joinToString(separator = " • ") { "${it}B" }
    }

    fun attemptedSizesLabel(): String {
        return attemptedSizes.joinToString(separator = " • ") { "${it}B" }
    }
}
