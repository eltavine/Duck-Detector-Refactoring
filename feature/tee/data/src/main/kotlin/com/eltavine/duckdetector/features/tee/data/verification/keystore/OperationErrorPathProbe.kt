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
import android.security.keystore.KeyProperties
import com.eltavine.duckdetector.capability.attestation.data.AndroidKeyStoreTools
import java.io.Closeable
import java.lang.reflect.InvocationTargetException
import java.security.KeyStore
import java.util.concurrent.CancellationException

class OperationErrorPathProbe(
    private val binderClient: Keystore2PrivateBinderClient = Keystore2PrivateBinderClient(),
) {
    fun inspect(): OperationErrorPathResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return OperationErrorPathResult(
                executed = false,
                detail = "Operation error-path probe requires Android 12 or newer.",
            )
        }
        return observe(OperationErrorPathResult::notCompleted) {
            val service = checkNotNull(binderClient.getKeystoreService()) { "Keystore2 service unavailable." }
            val keyStore = AndroidKeyStoreTools.loadKeyStore()
            // Run independently: an inaccessible AES key must not erase an observed EC divergence.
            val signing = observe({ SigningChecks.unavailable(it) }) { inspectSigning(service, keyStore) }
            val gcm = observe({ GcmOrderCheck(GcmAadOrder.INCONCLUSIVE, it) }) { inspectGcm(service, keyStore) }
            signing.result(gcm)
        }
    }

    private fun inspectSigning(service: Any, keyStore: KeyStore): SigningChecks {
        val alias = "duck_operation_err_${System.nanoTime()}"
        try {
            AndroidKeyStoreTools.generateSigningEcKey(
                keyStore = keyStore,
                alias = alias,
                subject = "CN=DuckDetector Operation Error, O=Eltavine",
                useStrongBox = false,
            )
            val key = resolveKey(service, alias)
            var params = binderClient.createSigningOperationParameters()
            var fallbackReason: String? = null
            val first = try {
                openOperation(key, params)
            } catch (failure: Throwable) {
                failure.rethrowIfFatalOrCancelled()
                fallbackReason = binderClient.describeThrowable(failure)
                params = binderClient.createSigningOperationParametersWithAlgorithm()
                openOperation(key, params)
            }
            val aad = first.use(::checkSigningAad)
            val oversized = observe({ OperationCheck(null, it) }) {
                openOperation(key, params).use(::checkOversizedUpdate)
            }
            val afterAbort = observe({ OperationCheck(null, it) }) {
                openOperation(key, params).use(::checkUpdateAfterAbort)
            }
            return SigningChecks(aad, oversized, afterAbort, fallbackReason = fallbackReason)
        } finally {
            AndroidKeyStoreTools.safeDelete(keyStore, alias)
        }
    }

    private fun inspectGcm(service: Any, keyStore: KeyStore): GcmOrderCheck {
        val alias = "duck_operation_gcm_${System.nanoTime()}"
        try {
            generateAesKey(alias, useStrongBox = false) {
                setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            }
            val key = resolveKey(service, alias)
            return openOperation(key, binderClient.createGcmEncryptionParameters()).use(::checkGcmAadOrder)
        } finally {
            AndroidKeyStoreTools.safeDelete(keyStore, alias)
        }
    }

    private data class OperationKey(val securityLevel: Any, val descriptor: Any)

    private fun resolveKey(service: Any, alias: String): OperationKey {
        val requested = binderClient.createKeyDescriptor(alias)
        val response = checkNotNull(binderClient.getKeyEntryResponse(service, requested)) {
            "Keystore2 getKeyEntry returned no entry."
        }
        val descriptor = binderClient.resolveFollowUpDescriptor(requested, response)
        val securityLevel = binderClient.getSecurityLevelBinder(response)
            ?: binderClient.resolveSecurityLevel(service, Keystore2PrivateBinderClient.SECURITY_LEVEL_TRUSTED_ENVIRONMENT)
        return OperationKey(checkNotNull(securityLevel) { "IKeystoreSecurityLevel binder was unavailable." }, descriptor)
    }

    private fun openOperation(key: OperationKey, params: List<Any>): ErrorPathBinderOperation {
        val response = binderClient.createOperation(key.securityLevel, key.descriptor, params)
        val handle = checkNotNull(binderClient.getOperationHandle(response)) { "Missing operation handle." }
        return ErrorPathBinderOperation(binderClient, handle)
    }

    private inline fun <T> observe(onFailure: (String) -> T, block: () -> T): T = try {
        block()
    } catch (failure: Throwable) {
        failure.rethrowIfFatalOrCancelled()
        onFailure(binderClient.describeThrowable(failure))
    }
}

/** The same handle must reach every call, even the check immediately after abort. */
internal class ErrorPathBinderOperation(
    private val binderClient: Keystore2PrivateBinderClient,
    private val handle: Any,
) : ErrorPathOperation, Closeable {
    private var finalized = false

    override fun updateAad(input: ByteArray) = call { binderClient.updateAadOperation(handle, input) }

    override fun update(input: ByteArray): OperationReply {
        val reply = call { binderClient.updateOperation(handle, input) }
        // An unexpected successful update after abort may have left a live operation to release.
        if (reply == OperationReply.Accepted) finalized = false
        return reply
    }

    override fun abort(): OperationReply {
        val reply = call { binderClient.abortOperation(handle) }
        finalized = reply == OperationReply.Accepted || reply == OperationReply.Rejected(INVALID_OPERATION_HANDLE)
        return reply
    }

    override fun close() {
        if (!finalized) abort()
    }

    private inline fun call(block: () -> Unit): OperationReply = try {
        block()
        OperationReply.Accepted
    } catch (failure: Throwable) {
        failure.rethrowIfFatalOrCancelled()
        binderClient.extractServiceSpecificErrorCode(failure)?.let { OperationReply.Rejected(it) }
            ?: OperationReply.Unavailable(binderClient.describeThrowable(failure))
    }
}

// Hidden APIs may be missing on an OEM build. Reflection also wraps exceptions from the target.
private fun Throwable.rethrowIfFatalOrCancelled() {
    val cause = if (this is InvocationTargetException) targetException ?: this else this
    if (cause is CancellationException || (cause !is Exception && cause !is LinkageError)) throw cause
}

private data class SigningChecks(
    val aad: OperationCheck,
    val oversized: OperationCheck,
    val afterAbort: OperationCheck,
    val fallbackReason: String?,
    val setupError: String? = null,
) {
    fun result(gcm: GcmOrderCheck): OperationErrorPathResult {
        val detail = buildString {
            if (setupError != null) {
                append("Signing unavailable: $setupError")
            } else {
                append("updateAadRejected=${aad.matched} (${aad.detail})")
                append(", oversizedUpdateRejected=${oversized.matched} (${oversized.detail})")
                append(", abortInvalidatedHandle=${afterAbort.matched} (${afterAbort.detail})")
                append(", compatFallback=${fallbackReason != null}")
                fallbackReason?.let { append(" ($it)") }
            }
            append(" • AES-GCM: ${gcm.detail}")
        }
        return OperationErrorPathResult(
            executed = true,
            createOperationSucceeded = setupError == null,
            updateAadRejected = aad.matched,
            oversizedUpdateRejected = oversized.matched,
            abortInvalidatedHandle = afterAbort.matched,
            fallbackCompatParamsUsed = fallbackReason != null,
            gcmAadOrder = gcm.order,
            detail = detail,
        )
    }

    companion object {
        fun unavailable(reason: String): SigningChecks {
            val missing = OperationCheck(null, reason)
            return SigningChecks(missing, missing, missing, fallbackReason = null, setupError = reason)
        }
    }
}

/** Only a confirmed successful call in a forbidden state constitutes a divergence. */
data class OperationErrorPathResult(
    val executed: Boolean,
    val createOperationSucceeded: Boolean = false,
    val updateAadRejected: Boolean? = null,
    val oversizedUpdateRejected: Boolean? = null,
    val abortInvalidatedHandle: Boolean? = null,
    val fallbackCompatParamsUsed: Boolean = false,
    val gcmAadOrder: GcmAadOrder = GcmAadOrder.INCONCLUSIVE,
    val probeError: String? = null,
    val detail: String,
) {
    val semanticsDiverged: Boolean
        get() = oversizedUpdateRejected == false || abortInvalidatedHandle == false ||
            gcmAadOrder == GcmAadOrder.LATE_AAD_ACCEPTED ||
            gcmAadOrder == GcmAadOrder.ABORT_ACCEPTED_AFTER_INVALID_TAG

    // Signing AAD has no mandatory rejection. Missing that observation alone cannot reduce
    // coverage of the enforceable checks, and skipped scans have no coverage obligation.
    val coverageLimited: Boolean
        get() = probeError != null || (executed && (oversizedUpdateRejected == null ||
            abortInvalidatedHandle == null || gcmAadOrder == GcmAadOrder.INCONCLUSIVE))

    val subChecksIncomplete: Boolean
        get() = updateAadRejected == null || coverageLimited

    companion object {
        fun notCompleted(reason: String) = OperationErrorPathResult(
            executed = false,
            probeError = reason,
            detail = reason,
        )
    }
}
