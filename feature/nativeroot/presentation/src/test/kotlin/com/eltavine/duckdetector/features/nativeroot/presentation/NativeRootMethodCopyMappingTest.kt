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
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeRootMethodCopyMappingTest {

    @Test
    fun `every method maps to its own typed method label key`() {
        val expected = mapOf(
            NativeRootMethod.KSU_READONLY_SUPERCALL to NativeRootCopyKey.ROW_KSU_SUPERCALL,
            NativeRootMethod.NR_SUPERCALL_PROBE to NativeRootCopyKey.METHOD_ROW_NR_SUPERCALL,
            NativeRootMethod.KERNELPATCH_SUPERKEY to NativeRootCopyKey.METHOD_ROW_SUPERKEY,
            NativeRootMethod.DEVPTS_PERMISSION_CHECK to NativeRootCopyKey.METHOD_ROW_DEVPTS,
            NativeRootMethod.PERMISSION_BOUNDARY_CHECK to NativeRootCopyKey.METHOD_ROW_PERMISSION_BOUNDARY,
            NativeRootMethod.PRCTL_PROBE to NativeRootCopyKey.ROW_KERNELSU_PRCTL,
            NativeRootMethod.SUSFS_SIDE_CHANNEL to NativeRootCopyKey.ROW_SUSFS,
            NativeRootMethod.SELF_PROCESS_IOC to NativeRootCopyKey.ROW_SELF_PROCESS_IOC,
            NativeRootMethod.ISOLATED_MOUNT_DRIFT to NativeRootCopyKey.ROW_ISOLATED_MOUNT_DRIFT,
            NativeRootMethod.KSU_MANAGER_FINGERPRINT to NativeRootCopyKey.ROW_MANAGER_FINGERPRINT,
            NativeRootMethod.KSU_THRONE_HUNT to NativeRootCopyKey.ROW_THRONE_HUNT,
            NativeRootMethod.RUNTIME_ARTIFACTS to NativeRootCopyKey.ROW_RUNTIME_PATHS,
            NativeRootMethod.CGROUP_LEAKAGE to NativeRootCopyKey.ROW_CGROUP_LEAKAGE,
            NativeRootMethod.KERNEL_TRACES to NativeRootCopyKey.METHOD_ROW_KERNEL_TRACES,
            NativeRootMethod.PROPERTY_RESIDUE to NativeRootCopyKey.METHOD_ROW_PROPERTY_RESIDUE,
            NativeRootMethod.TEMP_ROOT_ARTIFACTS to NativeRootCopyKey.METHOD_ROW_TEMP_ROOT,
            NativeRootMethod.NATIVE_LIBRARY to NativeRootCopyKey.METHOD_ROW_NATIVE_LIBRARY,
            NativeRootMethod.SIGNAL_SUMMARY to NativeRootCopyKey.METHOD_ROW_SIGNAL_SUMMARY,
            NativeRootMethod.KSU_WRAPPER_REFERENCE_LEAK to NativeRootCopyKey.METHOD_ROW_WRAPPER_LEAK,
            NativeRootMethod.SELF_UIDS to NativeRootCopyKey.METHOD_ROW_SELF_UIDS,
            NativeRootMethod.PRIVILEGED_IDENTITY to NativeRootCopyKey.METHOD_ROW_PRIVILEGED_IDENTITY,
            NativeRootMethod.SOCK_DIAG to NativeRootCopyKey.METHOD_ROW_SOCK_DIAG,
            NativeRootMethod.PAGE_PAIR to NativeRootCopyKey.METHOD_ROW_PAGE_PAIR,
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
    fun `copy id and key adapters are inverse over every entry`() {
        NativeRootCopyId.entries.forEach { id ->
            assertEquals("$id round trip", id, id.toCopyKey().toDomainId())
        }
        NativeRootCopyKey.entries.forEach { key ->
            assertEquals("$key round trip", key, key.toDomainId().toCopyKey())
        }
    }
}
