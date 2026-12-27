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

package com.eltavine.duckdetector.features.sui.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.sui.domain.SuiDetailArg
import com.eltavine.duckdetector.features.sui.domain.SuiDetailKind
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignalDetail
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class SuiSignalCopyMapperTest {
    private val mapper = SuiSignalCopyMapper()

    @Test
    fun `legacy signals without typed semantics keep canonical labels and details literal`() {
        assertEquals(UiText.Literal("canonical label"), mapper.label(null, "canonical label"))
        assertEquals(UiText.Literal("canonical detail"), mapper.detail(null, "canonical detail"))
    }

    @Test
    fun `every fixed label maps to its own authored message key`() {
        val expected = mapOf(
            SuiFixedLabel.DIRECT_BINDER to SuiCopyKey.LABEL_DIRECT_BINDER,
            SuiFixedLabel.LEGACY_BROADCAST to SuiCopyKey.LABEL_LEGACY_BROADCAST,
            SuiFixedLabel.NATIVE_ISOLATED_MOUNTS to SuiCopyKey.LABEL_NATIVE_ISOLATED_MOUNTS,
            SuiFixedLabel.LEGACY_RAW_BINDER to SuiCopyKey.LABEL_LEGACY_RAW_BINDER,
            SuiFixedLabel.ORIGINAL_BINDER_TIMING to SuiCopyKey.LABEL_ORIGINAL_BINDER_TIMING,
            SuiFixedLabel.PAIRED_KERNEL_TIMING to SuiCopyKey.LABEL_PAIRED_KERNEL_TIMING,
            SuiFixedLabel.ISOLATED_COVERAGE to SuiCopyKey.LABEL_ISOLATED_COVERAGE,
            SuiFixedLabel.PASSIVE_COVERAGE to SuiCopyKey.LABEL_PASSIVE_COVERAGE,
            SuiFixedLabel.ISOLATED_SUI_BINDER to SuiCopyKey.LABEL_ISOLATED_SUI_BINDER,
            SuiFixedLabel.ISOLATED_LEGACY_RAW_BINDER to SuiCopyKey.LABEL_ISOLATED_LEGACY_RAW_BINDER,
            SuiFixedLabel.ISOLATED_LEGACY_SHIZUKU_BROADCAST to SuiCopyKey.LABEL_ISOLATED_LEGACY_SHIZUKU_BROADCAST,
            SuiFixedLabel.ISOLATED_PASSIVE_COVERAGE to SuiCopyKey.LABEL_ISOLATED_PASSIVE_COVERAGE,
            SuiFixedLabel.SUI_MOUNT_ARTIFACTS to SuiCopyKey.LABEL_SUI_MOUNT_ARTIFACTS,
            SuiFixedLabel.MOUNTINFO to SuiCopyKey.LABEL_MOUNTINFO,
            SuiFixedLabel.PROCESS_MAPPINGS to SuiCopyKey.LABEL_PROCESS_MAPPINGS,
            SuiFixedLabel.FILE_DESCRIPTORS to SuiCopyKey.LABEL_FILE_DESCRIPTORS,
            SuiFixedLabel.MOUNT_TABLE to SuiCopyKey.LABEL_MOUNT_TABLE,
            SuiFixedLabel.SELINUX_CONTEXT to SuiCopyKey.LABEL_SELINUX_CONTEXT,
            SuiFixedLabel.SUI_MANAGER to SuiCopyKey.LABEL_SUI_MANAGER,
        )
        assertEquals(SuiFixedLabel.entries.toSet(), expected.keys)
        expected.forEach { (kind, key) ->
            val copy = mapper.label(SuiSignalLabel.Fixed(kind), "ignored canonical wording")
            assertEmptyMessage(key, copy)
        }
    }

    @Test
    fun `rule paths and raw labels stay literal and isolated labels compose typed nested labels`() {
        val path = "/system/framework/sui.jar"
        val raw = "_SUI transact=7 errno=13 uid=10123"
        assertEquals(UiText.Literal(path), mapper.label(SuiSignalLabel.RulePath(path), "rule title"))
        assertEquals(UiText.Literal(raw), mapper.label(SuiSignalLabel.Raw(raw), "ignored"))

        val inner = SuiSignalLabel.Fixed(SuiFixedLabel.DIRECT_BINDER)
        val isolated = mapper.label(SuiSignalLabel.Isolated(inner), "ignored")
        assertEquals(
            UiText.Message(
                SuiCopyKey.LABEL_ISOLATED_PREFIX,
                listOf(TextArg.Nested(UiText.Message(SuiCopyKey.LABEL_DIRECT_BINDER))),
            ),
            isolated,
        )
        val nestedRaw = mapper.label(SuiSignalLabel.Isolated(SuiSignalLabel.Raw(raw)), "ignored")
        assertEquals(
            UiText.Message(SuiCopyKey.LABEL_ISOLATED_PREFIX, listOf(TextArg.Nested(UiText.Literal(raw)))),
            nestedRaw,
        )
    }

    @Test
    fun `every authored detail kind maps to its own message key`() {
        val expected = linkedMapOf(
            SuiDetailKind.ACTIVITY_MANAGER_UNAVAILABLE to SuiCopyKey.DETAIL_ACTIVITY_MANAGER_UNAVAILABLE,
            SuiDetailKind.DEADLINE_EXCEEDED to SuiCopyKey.DETAIL_DEADLINE_EXCEEDED,
            SuiDetailKind.SHIZUKU_TARGET_INSTALLED to SuiCopyKey.DETAIL_SHIZUKU_TARGET_INSTALLED,
            SuiDetailKind.BROADCAST_REJECTED to SuiCopyKey.DETAIL_BROADCAST_REJECTED,
            SuiDetailKind.NO_SERVER_CALLBACK to SuiCopyKey.DETAIL_NO_SERVER_CALLBACK,
            SuiDetailKind.CALLBACK_WITHOUT_BINDER to SuiCopyKey.DETAIL_CALLBACK_WITHOUT_BINDER,
            SuiDetailKind.SERVICE_DESCRIPTOR to SuiCopyKey.DETAIL_SERVICE_DESCRIPTOR,
            SuiDetailKind.UNEXPECTED_SERVICE_DESCRIPTOR to SuiCopyKey.DETAIL_UNEXPECTED_SERVICE_DESCRIPTOR,
            SuiDetailKind.DESCRIPTOR_DEADLINE_EXCEEDED to SuiCopyKey.DETAIL_DESCRIPTOR_DEADLINE_EXCEEDED,
            SuiDetailKind.NO_ROOT_MOUNT_RECORD to SuiCopyKey.DETAIL_NO_ROOT_MOUNT_RECORD,
            SuiDetailKind.NO_SUI_MOUNT_MARKER to SuiCopyKey.DETAIL_NO_SUI_MOUNT_MARKER,
            SuiDetailKind.MOUNTINFO_UNAVAILABLE to SuiCopyKey.DETAIL_MOUNTINFO_UNAVAILABLE,
            SuiDetailKind.NATIVE_SCAN_UNAVAILABLE to SuiCopyKey.DETAIL_NATIVE_SCAN_UNAVAILABLE,
            SuiDetailKind.UNEXPECTED_ISOLATED_UID to SuiCopyKey.DETAIL_UNEXPECTED_ISOLATED_UID,
            SuiDetailKind.UNSUPPORTED_AIDL_LAYOUT to SuiCopyKey.DETAIL_UNSUPPORTED_AIDL_LAYOUT,
            SuiDetailKind.TARGET_ABSENCE_UNVERIFIED_SKIPPED to SuiCopyKey.DETAIL_TARGET_ABSENCE_UNVERIFIED_SKIPPED,
            SuiDetailKind.ISOLATED_SERVICE_UNAVAILABLE to SuiCopyKey.DETAIL_ISOLATED_SERVICE_UNAVAILABLE,
            SuiDetailKind.ISOLATED_TRANSACTION_REJECTED to SuiCopyKey.DETAIL_ISOLATED_TRANSACTION_REJECTED,
            SuiDetailKind.INCOMPLETE_PASSIVE_STREAM to SuiCopyKey.DETAIL_INCOMPLETE_PASSIVE_STREAM,
            SuiDetailKind.INVALID_ISOLATED_RESULT_COUNT to SuiCopyKey.DETAIL_INVALID_ISOLATED_RESULT_COUNT,
            SuiDetailKind.UNEXPECTED_ISOLATED_RESULT_LABEL to SuiCopyKey.DETAIL_UNEXPECTED_ISOLATED_RESULT_LABEL,
            SuiDetailKind.TARGET_ABSENCE_UNVERIFIED to SuiCopyKey.DETAIL_TARGET_ABSENCE_UNVERIFIED,
            SuiDetailKind.PREVIOUS_TIMING_WORKER_RUNNING to SuiCopyKey.DETAIL_PREVIOUS_TIMING_WORKER_RUNNING,
            SuiDetailKind.TIMING_DEADLINE_EXCEEDED to SuiCopyKey.DETAIL_TIMING_DEADLINE_EXCEEDED,
        )
        assertEquals(SuiDetailKind.entries.toSet(), expected.keys)
        expected.forEach { (kind, key) ->
            val copy = mapper.detail(SuiSignalDetail.Message(kind), "ignored canonical wording")
            assertEmptyMessage(key, copy)
        }
    }

    @Test
    fun `message arguments preserve raw technical values and typed counts`() {
        val descriptor = mapper.detail(
            SuiSignalDetail.Message(
                SuiDetailKind.SERVICE_DESCRIPTOR,
                listOf(SuiDetailArg.Raw("android.app.IActivityManager")),
            ),
            "ignored",
        )
        assertEquals(
            UiText.Message(
                SuiCopyKey.DETAIL_SERVICE_DESCRIPTOR,
                listOf(TextArg.Literal("android.app.IActivityManager")),
            ),
            descriptor,
        )

        val rejected = mapper.detail(
            SuiSignalDetail.Message(
                SuiDetailKind.BROADCAST_REJECTED,
                listOf(SuiDetailArg.Raw("value=42; errno=13")),
            ),
            "ignored",
        )
        assertEquals(
            UiText.Message(SuiCopyKey.DETAIL_BROADCAST_REJECTED, listOf(TextArg.Literal("value=42; errno=13"))),
            rejected,
        )

        val count = mapper.detail(
            SuiSignalDetail.Message(SuiDetailKind.INVALID_ISOLATED_RESULT_COUNT, listOf(SuiDetailArg.Count(3L))),
            "ignored",
        )
        assertEquals(
            UiText.Message(SuiCopyKey.DETAIL_INVALID_ISOLATED_RESULT_COUNT, listOf(TextArg.Count(3L))),
            count,
        )
    }

    @Test
    fun `raw evidence never becomes a copy lookup even when it looks like a placeholder`() {
        val raw = "_SUI transact=7; %1\$s errno=13 uid=10123"
        val viaRaw = mapper.detail(SuiSignalDetail.Raw(raw), "different canonical detail")
        assertEquals(UiText.Literal(raw), viaRaw)
        assertEquals(UiText.Literal(raw), mapper.detail(SuiSignalDetail.Raw(raw), raw))

        val asArgument = mapper.detail(
            SuiSignalDetail.Message(SuiDetailKind.SERVICE_DESCRIPTOR, listOf(SuiDetailArg.Raw(raw))),
            "ignored",
        )
        assertEquals(
            UiText.Message(SuiCopyKey.DETAIL_SERVICE_DESCRIPTOR, listOf(TextArg.Literal(raw))),
            asArgument,
        )
    }

    @Test
    fun `descriptor composition keeps raw base and typed descriptor message distinct`() {
        val base = SuiSignalDetail.Raw("_SUI transact=7 errno=13")
        val descriptor = SuiSignalDetail.Message(
            SuiDetailKind.SERVICE_DESCRIPTOR,
            listOf(SuiDetailArg.Raw("android.app.IActivityManager")),
        )
        val mapped = mapper.detail(SuiSignalDetail.AppendDescriptor(base, descriptor), "ignored")
        val nestedDescriptor = UiText.Message(
            SuiCopyKey.DETAIL_SERVICE_DESCRIPTOR,
            listOf(TextArg.Literal("android.app.IActivityManager")),
        )
        assertEquals(
            UiText.Message(
                SuiCopyKey.DETAIL_COMPOSED_PAIR,
                listOf(TextArg.Nested(UiText.Literal("_SUI transact=7 errno=13")), TextArg.Nested(nestedDescriptor)),
            ),
            mapped,
        )
    }

    @Test
    fun `elapsed suffix carries typed milliseconds and nested base`() {
        val base = SuiSignalDetail.Message(SuiDetailKind.DEADLINE_EXCEEDED)
        val mapped = mapper.detail(SuiSignalDetail.AppendElapsed(base, 1250L), "ignored")
        assertEquals(
            UiText.Message(
                SuiCopyKey.DETAIL_ELAPSED_SUFFIX,
                listOf(
                    TextArg.Nested(UiText.Message(SuiCopyKey.DETAIL_DEADLINE_EXCEEDED)),
                    TextArg.Count(1250L),
                ),
            ),
            mapped,
        )
    }

    @Test
    fun `isolated uid prefix carries typed uid and nested inner message`() {
        val inner = SuiSignalDetail.Message(SuiDetailKind.NO_SUI_MOUNT_MARKER)
        val mapped = mapper.detail(SuiSignalDetail.IsolatedUid(10123, inner), "ignored")
        assertEquals(
            UiText.Message(
                SuiCopyKey.DETAIL_ISOLATED_UID_PREFIX,
                listOf(
                    TextArg.Count(10123L),
                    TextArg.Nested(UiText.Message(SuiCopyKey.DETAIL_NO_SUI_MOUNT_MARKER)),
                ),
            ),
            mapped,
        )
    }

    @Test
    fun `composed nested structures retain identity and typed leaf values`() {
        val inner = SuiSignalDetail.Raw("callback=null")
        val mapped = mapper.detail(SuiSignalDetail.IsolatedUid(42, SuiSignalDetail.Raw("errno=13")), "ignored")
        val message = mapped as UiText.Message
        assertEquals(SuiCopyKey.DETAIL_ISOLATED_UID_PREFIX, message.key)
        assertEquals(TextArg.Count(42L), message.args[0])
        val raw = (message.args[1] as TextArg.Nested).text as UiText.Literal
        assertEquals("errno=13", raw.value)
        assertSame(raw, (message.args[1] as TextArg.Nested).text)
        assertEquals(UiText.Literal(inner.text), mapper.detail(SuiSignalDetail.Raw(inner.text), "ignored"))
    }

    private fun assertEmptyMessage(key: SuiCopyKey, text: UiText) {
        val message = text as UiText.Message
        assertEquals(key, message.key)
        assertTrue(message.args.isEmpty())
    }
}
