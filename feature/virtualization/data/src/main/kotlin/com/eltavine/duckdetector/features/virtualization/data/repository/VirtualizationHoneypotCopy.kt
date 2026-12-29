/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.virtualization.data.repository

import com.eltavine.duckdetector.capability.helperprocess.data.SacrificialSyscallPackResult
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationSyscallPackItem
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationTrapResult
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopySeparator
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.rawArg

internal enum class VirtualizationHoneypotKind {
    TIMING,
    SYSCALL_PARITY,
    ASM_COUNTER,
    ASM_RAW_SYSCALL,
}

private val FIELDS = Regex("""([a-z_]+)=([^\s]+)""")

internal fun trapDetailCopy(
    kind: VirtualizationHoneypotKind,
    result: VirtualizationTrapResult,
): VirtualizationCopyText? {
    if (result.detail.isBlank()) return null
    if (!result.available) return message(VirtualizationCopyId.HONEYPOT_TRAP_NOT_RUN)
    if (!result.supported) {
        return message(
            when (kind) {
                VirtualizationHoneypotKind.ASM_COUNTER -> VirtualizationCopyId.HONEYPOT_ASM_COUNTER_UNSUPPORTED
                VirtualizationHoneypotKind.ASM_RAW_SYSCALL -> VirtualizationCopyId.HONEYPOT_ASM_RAW_UNSUPPORTED
                else -> VirtualizationCopyId.HONEYPOT_TRAP_UNSUPPORTED
            },
        )
    }
    val parts = mutableListOf<VirtualizationCopyText>()
    parts += message(
        when (kind) {
            VirtualizationHoneypotKind.TIMING -> VirtualizationCopyId.HONEYPOT_NATIVE_TIMING_DESCRIPTION
            VirtualizationHoneypotKind.SYSCALL_PARITY -> VirtualizationCopyId.HONEYPOT_NATIVE_SYSCALL_PARITY_DESCRIPTION
            VirtualizationHoneypotKind.ASM_COUNTER -> VirtualizationCopyId.HONEYPOT_ASM_COUNTER_DESCRIPTION
            VirtualizationHoneypotKind.ASM_RAW_SYSCALL -> VirtualizationCopyId.HONEYPOT_ASM_RAW_SYSCALL_DESCRIPTION
        },
    )
    result.attempts.forEachIndexed { index, attempt ->
        parts += attemptCopy(kind, index + 1, attempt.detail)
    }
    return joinedCopy(parts, VirtualizationCopySeparator.LINE)
}

internal fun sacrificialPackDetailCopy(result: SacrificialSyscallPackResult): VirtualizationCopyText? {
    if (result.detail.isBlank()) return null
    return when {
        !result.available -> message(VirtualizationCopyId.HONEYPOT_SYSCALL_PACK_NOT_RUN)
        result.disabled -> message(VirtualizationCopyId.HONEYPOT_SYSCALL_PACK_DISABLED)
        !result.supported -> message(VirtualizationCopyId.HONEYPOT_SYSCALL_PACK_UNSUPPORTED)
        else -> message(VirtualizationCopyId.HONEYPOT_SYSCALL_PACK_DESCRIPTION)
    }
}

internal fun sacrificialItemDetailCopy(item: VirtualizationSyscallPackItem): VirtualizationCopyText? {
    val parts = mutableListOf<VirtualizationCopyText>()
    parts += message(
        VirtualizationCopyId.HONEYPOT_SYSCALL_ITEM_SUMMARY,
        rawArg(item.label),
        countArg(item.suspiciousAttempts),
        countArg(item.completedAttempts),
    )
    if (item.detail.isNotBlank()) parts += packAttemptCopy(1, item.detail)
    return joinedCopy(parts, VirtualizationCopySeparator.LINE)
}

/**
 * Signal details intentionally omit the method-level item summary. The native bridge keeps only
 * the first attempt in [VirtualizationSyscallPackItem.detail] and the remaining lines separately.
 */
internal fun sacrificialItemSignalDetailCopy(item: VirtualizationSyscallPackItem): VirtualizationCopyText? {
    val details = if (item.detail.isNotBlank()) {
        listOf(item.detail)
    } else {
        item.attempts.map { it.detail }
    }
    return joinedCopy(
        details.mapIndexed { index, detail -> packAttemptCopy(index + 1, detail) },
        VirtualizationCopySeparator.LINE,
    )
}

internal fun joinedCopy(
    parts: List<VirtualizationCopyText?>,
    separator: VirtualizationCopySeparator,
): VirtualizationCopyText? {
    val present = parts.filterNotNull()
    return when (present.size) {
        0 -> null
        1 -> present.single()
        else -> DomainCopyText.Join(present, separator)
    }
}

private fun attemptCopy(
    kind: VirtualizationHoneypotKind,
    number: Int,
    detail: String,
): VirtualizationCopyText {
    val fields = FIELDS.findAll(detail).associate { it.groupValues[1] to it.groupValues[2] }
    return when (kind) {
        VirtualizationHoneypotKind.TIMING -> if (detail.startsWith("mean=0ns")) {
            message(VirtualizationCopyId.HONEYPOT_TIMING_ATTEMPT_UNAVAILABLE, countArg(number))
        } else {
            values(fields, "mean", "cv", "unique_us_buckets")?.let { (mean, cv, buckets) ->
                message(
                    VirtualizationCopyId.HONEYPOT_TIMING_ATTEMPT,
                    countArg(number),
                    rawArg(mean.removeSuffix("ns")),
                    rawArg(cv),
                    rawArg(buckets),
                )
            } ?: raw(detail)
        }
        VirtualizationHoneypotKind.SYSCALL_PARITY -> {
            val result = values(
                fields,
                "libc_ret",
                "libc_errno",
                "raw_ret",
                "raw_errno",
                "libc_ns",
                "raw_ns",
            ) ?: return raw(detail)
            message(
                VirtualizationCopyId.HONEYPOT_PARITY_ATTEMPT,
                countArg(number),
                rawArg(result[0]),
                rawArg(result[1]),
                rawArg(result[2]),
                rawArg(result[3]),
                rawArg(result[4]),
                rawArg(result[5]),
            )
        }
        VirtualizationHoneypotKind.ASM_COUNTER -> if (detail.startsWith("freq=0")) {
            message(VirtualizationCopyId.HONEYPOT_ASM_COUNTER_ATTEMPT_UNAVAILABLE, countArg(number))
        } else {
            values(fields, "freq", "counter_delta", "counter_ns", "wall_ns")?.let { (freq, delta, counterNs, wallNs) ->
                message(
                    VirtualizationCopyId.HONEYPOT_ASM_COUNTER_ATTEMPT,
                    countArg(number),
                    rawArg(freq),
                    rawArg(delta),
                    rawArg(counterNs),
                    rawArg(wallNs),
                )
            } ?: raw(detail)
        }
        VirtualizationHoneypotKind.ASM_RAW_SYSCALL -> values(fields, "libc_getpid", "asm_getpid")?.let { (libc, asm) ->
            message(
                VirtualizationCopyId.HONEYPOT_ASM_RAW_ATTEMPT,
                countArg(number),
                rawArg(libc),
                rawArg(asm),
            )
        } ?: raw(detail)
    }
}

private fun packAttemptCopy(number: Int, detail: String): VirtualizationCopyText {
    if (detail.startsWith("wrapper pair disagreed")) {
        return message(VirtualizationCopyId.HONEYPOT_SYSCALL_ATTEMPT_UNSTABLE, countArg(number))
    }
    val fields = FIELDS.findAll(detail).associate { it.groupValues[1] to it.groupValues[2] }
    val result = values(
        fields,
        "wrapper_ret",
        "wrapper_errno",
        "wrapper_repeat_ret",
        "wrapper_repeat_errno",
        "asm_ret",
        "asm_errno",
    )
    val timing = values(
        fields,
        "wrapper_ns",
        "wrapper_repeat_ns",
        "asm_ns",
        "control_gap_ns",
        "asm_gap_ns",
    )
    if (result == null || timing == null) return raw(detail)
    val resultLine = message(
        VirtualizationCopyId.HONEYPOT_SYSCALL_ATTEMPT_RESULT,
        countArg(number),
        rawArg(result[0]),
        rawArg(result[1]),
        rawArg(result[2]),
        rawArg(result[3]),
        rawArg(result[4]),
        rawArg(result[5]),
    )
    val timingLine = message(
        VirtualizationCopyId.HONEYPOT_SYSCALL_ATTEMPT_TIMING,
        countArg(number),
        rawArg(timing[0]),
        rawArg(timing[1]),
        rawArg(timing[2]),
        rawArg(timing[3]),
        rawArg(timing[4]),
    )
    return joinedCopy(listOf(resultLine, timingLine), VirtualizationCopySeparator.LINE)!!
}

private fun values(fields: Map<String, String>, vararg names: String): List<String>? {
    val result = names.map { fields[it] ?: return null }
    return result
}

private fun raw(detail: String): VirtualizationCopyText = DomainCopyText.Literal(detail)
