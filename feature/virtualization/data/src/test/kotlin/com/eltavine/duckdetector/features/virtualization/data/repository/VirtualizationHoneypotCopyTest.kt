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
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationTrapAttempt
import com.eltavine.duckdetector.capability.helperprocess.data.VirtualizationTrapResult
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopySeparator
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.rawArg
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VirtualizationHoneypotCopyTest {
    private val pairDisagreed =
        "wrapper pair disagreed (wrapper_ret=-1 wrapper_errno=22 wrapper_repeat_ret=-1 " +
            "wrapper_repeat_errno=22 asm_ret=-1 asm_errno=22 wrapper_ns=101 wrapper_repeat_ns=102 " +
            "asm_ns=103 control_gap_ns=1 asm_gap_ns=2)"
    private val packFields =
        "wrapper_ret=-1 wrapper_errno=22 wrapper_repeat_ret=-1 wrapper_repeat_errno=22 " +
            "asm_ret=-1 asm_errno=22 wrapper_ns=101 wrapper_repeat_ns=102 asm_ns=103 " +
            "control_gap_ns=1 asm_gap_ns=2"

    @Test
    fun `blank canonical details fall back instead of manufacturing a probe result`() {
        assertNull(trapDetailCopy(VirtualizationHoneypotKind.TIMING, VirtualizationTrapResult()))
        assertNull(sacrificialPackDetailCopy(SacrificialSyscallPackResult()))
        assertNull(sacrificialItemSignalDetailCopy(VirtualizationSyscallPackItem(label = "openat2")))
    }

    @Test
    fun `trap lifecycle states use their semantic keys`() {
        val notRun = VirtualizationTrapResult(detail = "not sampled")
        assertEquals(
            message(VirtualizationCopyId.HONEYPOT_TRAP_NOT_RUN),
            trapDetailCopy(VirtualizationHoneypotKind.TIMING, notRun),
        )
        val unsupported = VirtualizationTrapResult(available = true, detail = "unsupported")
        assertEquals(
            message(VirtualizationCopyId.HONEYPOT_TRAP_UNSUPPORTED),
            trapDetailCopy(VirtualizationHoneypotKind.SYSCALL_PARITY, unsupported),
        )
        assertEquals(
            message(VirtualizationCopyId.HONEYPOT_ASM_COUNTER_UNSUPPORTED),
            trapDetailCopy(VirtualizationHoneypotKind.ASM_COUNTER, unsupported),
        )
        assertEquals(
            message(VirtualizationCopyId.HONEYPOT_ASM_RAW_UNSUPPORTED),
            trapDetailCopy(VirtualizationHoneypotKind.ASM_RAW_SYSCALL, unsupported),
        )
    }

    @Test
    fun `trap attempts translate recognized formats and retain unknown measurements`() {
        val result = VirtualizationTrapResult(
            available = true,
            supported = true,
            attempts = listOf(
                attempt("mean=0ns (no elapsed time resolved)"),
                attempt("mean=214ns cv=0.19 unique_us_buckets=1"),
                attempt("mean=999ns format-from-a-newer-native-probe"),
            ),
            detail = "nonblank",
        )
        assertJoin(
            trapDetailCopy(VirtualizationHoneypotKind.TIMING, result),
            message(VirtualizationCopyId.HONEYPOT_NATIVE_TIMING_DESCRIPTION),
            message(VirtualizationCopyId.HONEYPOT_TIMING_ATTEMPT_UNAVAILABLE, countArg(1)),
            message(
                VirtualizationCopyId.HONEYPOT_TIMING_ATTEMPT,
                countArg(2),
                rawArg("214"),
                rawArg("0.19"),
                rawArg("1"),
            ),
            DomainCopyText.Literal("mean=999ns format-from-a-newer-native-probe"),
        )
    }

    @Test
    fun `parity counter and raw syscall attempts map every numeric field`() {
        val parity = VirtualizationTrapResult(
            available = true,
            supported = true,
            attempts = listOf(
                attempt("libc_ret=-1 libc_errno=2 raw_ret=-1 raw_errno=2 libc_ns=12 raw_ns=34"),
                attempt("not a parity sample"),
            ),
            detail = "nonblank",
        )
        assertJoin(
            trapDetailCopy(VirtualizationHoneypotKind.SYSCALL_PARITY, parity),
            message(VirtualizationCopyId.HONEYPOT_NATIVE_SYSCALL_PARITY_DESCRIPTION),
            message(
                VirtualizationCopyId.HONEYPOT_PARITY_ATTEMPT,
                countArg(1),
                rawArg("-1"),
                rawArg("2"),
                rawArg("-1"),
                rawArg("2"),
                rawArg("12"),
                rawArg("34"),
            ),
            DomainCopyText.Literal("not a parity sample"),
        )

        val counter = VirtualizationTrapResult(
            available = true,
            supported = true,
            attempts = listOf(
                attempt("freq=0 (counter unavailable)"),
                attempt("freq=24000000 counter_delta=1000 counter_ns=41666 wall_ns=50000"),
            ),
            detail = "nonblank",
        )
        assertJoin(
            trapDetailCopy(VirtualizationHoneypotKind.ASM_COUNTER, counter),
            message(VirtualizationCopyId.HONEYPOT_ASM_COUNTER_DESCRIPTION),
            message(VirtualizationCopyId.HONEYPOT_ASM_COUNTER_ATTEMPT_UNAVAILABLE, countArg(1)),
            message(
                VirtualizationCopyId.HONEYPOT_ASM_COUNTER_ATTEMPT,
                countArg(2),
                rawArg("24000000"),
                rawArg("1000"),
                rawArg("41666"),
                rawArg("50000"),
            ),
        )

        val raw = VirtualizationTrapResult(
            available = true,
            supported = true,
            attempts = listOf(attempt("libc_getpid=1234 asm_getpid=1234")),
            detail = "nonblank",
        )
        assertJoin(
            trapDetailCopy(VirtualizationHoneypotKind.ASM_RAW_SYSCALL, raw),
            message(VirtualizationCopyId.HONEYPOT_ASM_RAW_SYSCALL_DESCRIPTION),
            message(
                VirtualizationCopyId.HONEYPOT_ASM_RAW_ATTEMPT,
                countArg(1),
                rawArg("1234"),
                rawArg("1234"),
            ),
        )
    }

    @Test
    fun `pack lifecycle and items preserve evidence while translating its framing`() {
        val detail = "Executed the syscall pack in a sacrificial child process."
        val unavailable = SacrificialSyscallPackResult(disabled = true, detail = "failed")
        assertEquals(
            message(VirtualizationCopyId.HONEYPOT_SYSCALL_PACK_NOT_RUN),
            sacrificialPackDetailCopy(unavailable),
        )
        assertEquals(
            message(VirtualizationCopyId.HONEYPOT_SYSCALL_PACK_DISABLED),
            sacrificialPackDetailCopy(unavailable.copy(available = true)),
        )
        assertEquals(
            message(VirtualizationCopyId.HONEYPOT_SYSCALL_PACK_UNSUPPORTED),
            sacrificialPackDetailCopy(unavailable.copy(available = true, disabled = false)),
        )
        assertEquals(
            message(VirtualizationCopyId.HONEYPOT_SYSCALL_PACK_DESCRIPTION),
            sacrificialPackDetailCopy(unavailable.copy(available = true, disabled = false, supported = true)),
        )

        val item = VirtualizationSyscallPackItem(
            label = "openat2",
            supported = true,
            completedAttempts = 3,
            suspiciousAttempts = 2,
            attempts = listOf(
                attempt(pairDisagreed),
                attempt(packFields),
                attempt("future-output must stay visible"),
            ),
            detail = "libc/raw/asm mismatch",
        )
        assertJoin(
            sacrificialItemDetailCopy(item),
            message(
                VirtualizationCopyId.HONEYPOT_SYSCALL_ITEM_SUMMARY,
                rawArg("openat2"),
                countArg(2),
                countArg(3),
            ),
            DomainCopyText.Literal("libc/raw/asm mismatch"),
        )
        assertEquals(
            DomainCopyText.Literal("libc/raw/asm mismatch"),
            sacrificialItemSignalDetailCopy(item),
        )

        val attemptsOnly = item.copy(
            detail = "",
            attempts = listOf(attempt(pairDisagreed), attempt(packFields)),
        )
        assertJoin(
            sacrificialItemSignalDetailCopy(attemptsOnly),
            message(VirtualizationCopyId.HONEYPOT_SYSCALL_ATTEMPT_UNSTABLE, countArg(1)),
            DomainCopyText.Join(
                listOf(
                    message(
                        VirtualizationCopyId.HONEYPOT_SYSCALL_ATTEMPT_RESULT,
                        countArg(2),
                        rawArg("-1"),
                        rawArg("22"),
                        rawArg("-1"),
                        rawArg("22"),
                        rawArg("-1"),
                        rawArg("22"),
                    ),
                    message(
                        VirtualizationCopyId.HONEYPOT_SYSCALL_ATTEMPT_TIMING,
                        countArg(2),
                        rawArg("101"),
                        rawArg("102"),
                        rawArg("103"),
                        rawArg("1"),
                        rawArg("2"),
                    ),
                ),
                VirtualizationCopySeparator.LINE,
            ),
        )
        assertEquals(
            message(
                VirtualizationCopyId.HONEYPOT_SYSCALL_ITEM_SUMMARY,
                rawArg("openat2"),
                countArg(2),
                countArg(3),
            ),
            sacrificialItemDetailCopy(attemptsOnly),
        )
    }

    private fun attempt(detail: String): VirtualizationTrapAttempt =
        VirtualizationTrapAttempt(suspicious = true, detail = detail)

    private fun assertJoin(
        actual: VirtualizationCopyText?,
        vararg expected: VirtualizationCopyText,
    ) {
        assertTrue("expected joined copy, was $actual", actual is DomainCopyText.Join)
        actual as DomainCopyText.Join
        val expectedParts = expected.toList()
        val parts = actual.parts
        assertEquals(VirtualizationCopySeparator.LINE, actual.separator)
        assertEquals(expectedParts.size, parts.size)
        expectedParts.forEachIndexed { index, item -> assertEquals(item, parts[index]) }
    }
}
