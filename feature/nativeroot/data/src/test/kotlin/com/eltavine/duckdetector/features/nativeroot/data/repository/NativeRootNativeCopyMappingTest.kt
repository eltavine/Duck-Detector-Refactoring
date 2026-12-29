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

package com.eltavine.duckdetector.features.nativeroot.data.repository

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.nativeroot.data.native.NativeRootNativeSnapshot
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootNativeCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootTextKey
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeRootNativeCopyMappingTest {

    @Test
    fun `native codes round trip through the generated enum`() {
        val codes = NativeRootNativeCopyId.entries.map { it.code }
        assertEquals(codes.size, codes.toSet().size)
        NativeRootNativeCopyId.entries.forEach { id ->
            assertEquals(id, NativeRootNativeCopyId.fromCode(id.code))
        }
    }

    @Test
    fun `typed detail copies are nested into method templates while raw details stay intact`() {
        val sideChannel = DomainCopyText.Message<NativeRootTextKey>(NativeRootNativeCopyId.PRCTL_VALUE_ERRNO, literal("13"))
        val superkey = DomainCopyText.Message<NativeRootTextKey>(NativeRootNativeCopyId.PRCTL_LABEL)
        val devpts = DomainCopyText.Message<NativeRootTextKey>(NativeRootNativeCopyId.PRCTL_DETAIL_VERSION, literal("v1"))
        val boundary = DomainCopyText.Message<NativeRootTextKey>(NativeRootNativeCopyId.PRCTL_DETAIL_ALTERNATIVE, literal("2"), literal("v1"))
        val susfs = DomainCopyText.Message<NativeRootTextKey>(NativeRootNativeCopyId.SUSFS_DETAIL_ATTEMPT, literal("1"), literal("2"))
        val snapshot = NativeRootNativeSnapshot(
            available = true,
            kernelPatchSideChannelDetail = "raw side channel",
            kernelPatchSideChannelDetailCopy = sideChannel,
            kernelPatchSuperkeyDetail = "raw superkey",
            kernelPatchSuperkeyDetailCopy = superkey,
            devptsAbnormalPermissionAvailable = true,
            devptsAbnormalPermissionCheckedCount = 1,
            devptsAbnormalPermissionDetail = "raw devpts",
            devptsAbnormalPermissionDetailCopy = devpts,
            permissionBoundaryAvailable = true,
            permissionBoundaryDetail = "raw boundary",
            permissionBoundaryDetailCopy = boundary,
            susfsProbeDetail = "raw susfs",
            susfsProbeDetailCopy = susfs,
        )

        val nr = methodRow(snapshot, "__NR_supercall probe")
        assertNested(nr.copy!!.detail, NativeRootCopyId.M_NR_SUPERCALL_DETAIL, sideChannel)
        assertTrue(nr.detail.contains("raw side channel"))

        val superkeyRow = methodRow(snapshot, "kernelpatch superkey")
        assertNested(superkeyRow.copy!!.detail, NativeRootCopyId.M_SUPERKEY_DETAIL, superkey)
        assertTrue(superkeyRow.detail.contains("Test Result: raw superkey"))

        val devptsRow = methodRow(snapshot, "devpts permission check")
        val devptsDetail = devptsRow.copy!!.detail as DomainCopyText.Message<NativeRootTextKey>
        assertEquals(NativeRootCopyId.M_DEVPTS_DETAIL, devptsDetail.key)
        assertSame(devpts, devptsDetail.nested(1))
        assertTrue(devptsRow.detail.contains("raw devpts"))

        val boundaryRow = methodRow(snapshot, "permission boundary check")
        assertNested(boundaryRow.copy!!.detail, NativeRootCopyId.M_PERMISSION_BOUNDARY_DETAIL, boundary)
        assertTrue(boundaryRow.detail.contains("raw boundary"))

        val susfsRow = methodRow(snapshot, "susfsSideChannel")
        val susfsResult = (susfsRow.copy!!.detail as DomainCopyText.Message<NativeRootTextKey>).nested(0) as DomainCopyText.Message<NativeRootTextKey>
        assertEquals(NativeRootCopyId.M_SUSFS_DETAIL_RESULT, susfsResult.key)
        assertSame(susfs, susfsResult.nested(0))
        assertTrue(susfsRow.detail.contains("Test Result: raw susfs"))
    }

    @Test
    fun `missing typed copies fall back to raw evidence literals nested in the same templates`() {
        val snapshot = NativeRootNativeSnapshot(
            available = true,
            kernelPatchSideChannelDetail = "legacy side channel",
            kernelPatchSuperkeyDetail = "legacy superkey",
            devptsAbnormalPermissionAvailable = true,
            devptsAbnormalPermissionCheckedCount = 1,
            devptsAbnormalPermissionDetail = "legacy devpts",
            permissionBoundaryAvailable = true,
            permissionBoundaryDetail = "legacy boundary",
            susfsProbeDetail = "legacy susfs",
        )

        assertNestedLiteral(methodRow(snapshot, "__NR_supercall probe").copy!!.detail, NativeRootCopyId.M_NR_SUPERCALL_DETAIL, "legacy side channel", 0)
        assertNestedLiteral(methodRow(snapshot, "kernelpatch superkey").copy!!.detail, NativeRootCopyId.M_SUPERKEY_DETAIL, "legacy superkey", 0)
        assertNestedLiteral(methodRow(snapshot, "devpts permission check").copy!!.detail, NativeRootCopyId.M_DEVPTS_DETAIL, "legacy devpts", 1)
        assertNestedLiteral(methodRow(snapshot, "permission boundary check").copy!!.detail, NativeRootCopyId.M_PERMISSION_BOUNDARY_DETAIL, "legacy boundary", 0)

        val susfs = methodRow(snapshot, "susfsSideChannel").copy!!.detail as DomainCopyText.Message<NativeRootTextKey>
        assertEquals(NativeRootCopyId.M_SUSFS_DETAIL, susfs.key)
        val result = susfs.nested(0) as DomainCopyText.Message<NativeRootTextKey>
        assertEquals(NativeRootCopyId.M_SUSFS_DETAIL_RESULT, result.key)
        assertEquals(DomainCopyText.Literal("legacy susfs"), result.nested(0))
    }

    private fun assertNested(text: UiText, key: NativeRootCopyId, expected: UiText) {
        val message = text as DomainCopyText.Message<NativeRootTextKey>
        assertEquals(key, message.key)
        assertSame(expected, message.nested(0))
    }

    private fun assertNestedLiteral(text: UiText, key: NativeRootCopyId, raw: String, index: Int) {
        val message = text as DomainCopyText.Message<NativeRootTextKey>
        assertEquals(key, message.key)
        assertEquals(DomainCopyText.Literal(raw), message.nested(index))
    }

    private fun DomainCopyText.Message<NativeRootTextKey>.nested(index: Int): UiText =
        (args[index] as DomainCopyArg.Nested).text as UiText

    private fun literal(value: String): TextArg = DomainCopyArg.Literal(value)
}
