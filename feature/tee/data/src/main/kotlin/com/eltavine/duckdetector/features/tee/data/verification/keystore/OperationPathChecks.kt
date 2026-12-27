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

/** A normal Binder return is distinct from both a service error and an unobservable call. */
internal sealed interface OperationReply {
    data object Accepted : OperationReply
    data class Rejected(val code: Int) : OperationReply
    data class Unavailable(val reason: String) : OperationReply
}

internal interface ErrorPathOperation {
    fun updateAad(input: ByteArray): OperationReply
    fun update(input: ByteArray): OperationReply
    fun abort(): OperationReply
}

// android.system.keystore2.ResponseCode and android.hardware.security.keymint.ErrorCode.
// A busy operation, a pruned handle or a transport failure cannot establish the expected error.
private const val TOO_MUCH_DATA = 21
internal const val INVALID_OPERATION_HANDLE = -28
private const val INVALID_TAG = -40
private const val INVALID_OPERATION = -76

internal data class OperationCheck(val matched: Boolean?, val detail: String)

private fun OperationReply.describe(): String = when (this) {
    OperationReply.Accepted -> "accepted"
    is OperationReply.Rejected -> "code $code"
    is OperationReply.Unavailable -> reason
}

private fun OperationReply.expectRejection(vararg expected: Int): OperationCheck = when (this) {
    OperationReply.Accepted -> OperationCheck(false, "accepted")
    is OperationReply.Rejected -> OperationCheck(if (code in expected) true else null, describe())
    is OperationReply.Unavailable -> OperationCheck(null, reason)
}

internal fun checkSigningAad(operation: ErrorPathOperation): OperationCheck {
    val reply = operation.updateAad("aad".encodeToByteArray())
    // The Rust TA can reject AAD on non-AEAD operations. The HAL does not mandate rejection.
    return reply.expectRejection(INVALID_TAG, INVALID_OPERATION)
}

internal fun checkOversizedUpdate(operation: ErrorPathOperation): OperationCheck =
    operation.update(ByteArray(0x8001)).expectRejection(TOO_MUCH_DATA)

internal fun checkUpdateAfterAbort(operation: ErrorPathOperation): OperationCheck {
    val aborted = operation.abort()
    if (aborted != OperationReply.Accepted) return OperationCheck(null, "abort: ${aborted.describe()}")
    return operation.update("after_abort".encodeToByteArray()).expectRejection(INVALID_OPERATION_HANDLE)
}

enum class GcmAadOrder {
    ENFORCED,
    LATE_AAD_ACCEPTED,
    ABORT_ACCEPTED_AFTER_INVALID_TAG,
    INCONCLUSIVE,
}

internal data class GcmOrderCheck(val order: GcmAadOrder, val detail: String)

/**
 * KeyMint VTS EncryptionOperationsTest.AesGcmAadOutOfOrder, observed through IKeystoreOperation.
 * A failure before the late AAD never tests ordering. After INVALID_TAG, keystore2 itself also
 * discards the operation, so the final abort cannot independently attest to the HAL's state.
 */
internal fun checkGcmAadOrder(operation: ErrorPathOperation): GcmOrderCheck {
    val aad = "aad".encodeToByteArray()
    val initial = operation.updateAad(aad)
    if (initial != OperationReply.Accepted) {
        return GcmOrderCheck(GcmAadOrder.INCONCLUSIVE, "initial AAD: ${initial.describe()}")
    }
    val data = operation.update(ByteArray(36) { it.toByte() })
    if (data != OperationReply.Accepted) {
        return GcmOrderCheck(GcmAadOrder.INCONCLUSIVE, "data: ${data.describe()}")
    }
    val late = operation.updateAad(aad)
    if (late == OperationReply.Accepted) {
        return GcmOrderCheck(GcmAadOrder.LATE_AAD_ACCEPTED, "late AAD accepted")
    }
    if (late != OperationReply.Rejected(INVALID_TAG)) {
        return GcmOrderCheck(GcmAadOrder.INCONCLUSIVE, "late AAD: ${late.describe()}")
    }
    val abort = operation.abort()
    val order = when (abort) {
        OperationReply.Rejected(INVALID_OPERATION_HANDLE) -> GcmAadOrder.ENFORCED
        OperationReply.Accepted -> GcmAadOrder.ABORT_ACCEPTED_AFTER_INVALID_TAG
        else -> GcmAadOrder.INCONCLUSIVE
    }
    return GcmOrderCheck(order, "late AAD: $INVALID_TAG, abort: ${abort.describe()}")
}
