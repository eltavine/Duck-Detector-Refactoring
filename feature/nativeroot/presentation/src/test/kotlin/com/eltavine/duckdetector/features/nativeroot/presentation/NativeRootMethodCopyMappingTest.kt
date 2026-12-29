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

package com.eltavine.duckdetector.features.nativeroot.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeRootMethodCopyMappingTest {

    @Test
    fun `every method maps to its own typed method label key`() {
        val expected = mapOf(
            NativeRootMethod.KSU_READONLY_SUPERCALL to NativeRootCopyId.ROW_KSU_SUPERCALL,
            NativeRootMethod.NR_SUPERCALL_PROBE to NativeRootCopyId.METHOD_ROW_NR_SUPERCALL,
            NativeRootMethod.KERNELPATCH_SUPERKEY to NativeRootCopyId.METHOD_ROW_SUPERKEY,
            NativeRootMethod.DEVPTS_PERMISSION_CHECK to NativeRootCopyId.METHOD_ROW_DEVPTS,
            NativeRootMethod.PERMISSION_BOUNDARY_CHECK to NativeRootCopyId.METHOD_ROW_PERMISSION_BOUNDARY,
            NativeRootMethod.PRCTL_PROBE to NativeRootCopyId.ROW_KERNELSU_PRCTL,
            NativeRootMethod.SUSFS_SIDE_CHANNEL to NativeRootCopyId.ROW_SUSFS,
            NativeRootMethod.SELF_PROCESS_IOC to NativeRootCopyId.ROW_SELF_PROCESS_IOC,
            NativeRootMethod.ISOLATED_MOUNT_DRIFT to NativeRootCopyId.ROW_ISOLATED_MOUNT_DRIFT,
            NativeRootMethod.KSU_MANAGER_FINGERPRINT to NativeRootCopyId.ROW_MANAGER_FINGERPRINT,
            NativeRootMethod.KSU_THRONE_HUNT to NativeRootCopyId.ROW_THRONE_HUNT,
            NativeRootMethod.RUNTIME_ARTIFACTS to NativeRootCopyId.ROW_RUNTIME_PATHS,
            NativeRootMethod.CGROUP_LEAKAGE to NativeRootCopyId.ROW_CGROUP_LEAKAGE,
            NativeRootMethod.KERNEL_TRACES to NativeRootCopyId.METHOD_ROW_KERNEL_TRACES,
            NativeRootMethod.PROPERTY_RESIDUE to NativeRootCopyId.METHOD_ROW_PROPERTY_RESIDUE,
            NativeRootMethod.TEMP_ROOT_ARTIFACTS to NativeRootCopyId.METHOD_ROW_TEMP_ROOT,
            NativeRootMethod.NATIVE_LIBRARY to NativeRootCopyId.METHOD_ROW_NATIVE_LIBRARY,
            NativeRootMethod.SIGNAL_SUMMARY to NativeRootCopyId.METHOD_ROW_SIGNAL_SUMMARY,
            NativeRootMethod.KSU_WRAPPER_REFERENCE_LEAK to NativeRootCopyId.METHOD_ROW_WRAPPER_LEAK,
            NativeRootMethod.SELF_UIDS to NativeRootCopyId.METHOD_ROW_SELF_UIDS,
            NativeRootMethod.PRIVILEGED_IDENTITY to NativeRootCopyId.METHOD_ROW_PRIVILEGED_IDENTITY,
            NativeRootMethod.SOCK_DIAG to NativeRootCopyId.METHOD_ROW_SOCK_DIAG,
            NativeRootMethod.PAGE_PAIR to NativeRootCopyId.METHOD_ROW_PAGE_PAIR,
        )
        assertEquals(NativeRootMethod.entries.toSet(), expected.keys)
        assertEquals(expected.size, expected.values.toSet().size)

        NativeRootMethod.entries.forEach { method ->
            val text = methodLabel(method)
            assertTrue("$method must map to a typed message, was $text", text is UiText.Message)
            val message = text as UiText.Message
            assertEquals("$method label key", expected.getValue(method), message.key)
            assertTrue("$method label must not carry arguments", message.args.isEmpty())
        }
    }

    @Test
    fun `presentation reuses each domain identifier directly`() {
        NativeRootCopyId.entries.forEach { id ->
            assertEquals(id, id.toCopyKey())
        }
    }

    @Test
    fun `placeholders keep method and timing labels paired with the stage value`() {
        val stages = listOf(
            NativeRootReport.loading() to NativeRootCopyId.VALUE_PENDING,
            NativeRootReport.failed("failed") to NativeRootCopyId.VALUE_FAILED,
        )
        for ((report, value) in stages) {
            val rows = buildMethodRows(report)
            assertEquals(16, rows.size)
            for (row in rows) {
                val label = when (row.label) {
                    "kernelSuPrctlTiming" -> UiText.Message(NativeRootCopyId.METHOD_ROW_KSU_TIMING)
                    "kernelSuSyscallTiming" -> UiText.Message(NativeRootCopyId.METHOD_ROW_SYSCALL_TIMING)
                    else -> methodLabel(NativeRootMethod.entries.single { it.label == row.label })
                }
                val copy = requireNotNull(row.copy)
                assertEquals(label, copy.label)
                assertEquals(UiText.Message(value), copy.value)
            }
        }
    }
}
