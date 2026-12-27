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

/** Maps typed signal provenance to copy; canonical text is only a fallback for legacy callers. */
class SuiSignalCopyMapper {

    fun label(semantics: SuiSignalLabel?, canonical: String): UiText =
        semantics?.let(::label) ?: UiText.Literal(canonical)

    private fun label(semantics: SuiSignalLabel): UiText = when (semantics) {
        is SuiSignalLabel.Fixed -> text(labelKey(semantics.kind))
        is SuiSignalLabel.RulePath -> UiText.Literal(semantics.path)
        is SuiSignalLabel.Raw -> UiText.Literal(semantics.text)
        is SuiSignalLabel.Isolated -> text(
            SuiCopyKey.LABEL_ISOLATED_PREFIX,
            TextArg.Nested(label(semantics.inner)),
        )
    }

    fun detail(semantics: SuiSignalDetail?, canonical: String): UiText =
        semantics?.let(::detail) ?: UiText.Literal(canonical)

    private fun detail(semantics: SuiSignalDetail): UiText = when (semantics) {
        is SuiSignalDetail.Raw -> UiText.Literal(semantics.text)
        is SuiSignalDetail.Message -> text(detailKey(semantics.kind), *semantics.args.map(::arg).toTypedArray())
        is SuiSignalDetail.AppendDescriptor -> text(
            SuiCopyKey.DETAIL_COMPOSED_PAIR,
            TextArg.Nested(detail(semantics.base)),
            TextArg.Nested(detail(semantics.descriptor)),
        )
        is SuiSignalDetail.AppendElapsed -> text(
            SuiCopyKey.DETAIL_ELAPSED_SUFFIX,
            TextArg.Nested(detail(semantics.base)),
            TextArg.Count(semantics.elapsedMillis),
        )
        is SuiSignalDetail.IsolatedUid -> text(
            SuiCopyKey.DETAIL_ISOLATED_UID_PREFIX,
            TextArg.Count(semantics.uid.toLong()),
            TextArg.Nested(detail(semantics.inner)),
        )
    }

    private fun arg(arg: SuiDetailArg): TextArg = when (arg) {
        is SuiDetailArg.Raw -> TextArg.Literal(arg.value)
        is SuiDetailArg.Count -> TextArg.Count(arg.value)
    }

    private fun labelKey(kind: SuiFixedLabel): SuiCopyKey = when (kind) {
        SuiFixedLabel.DIRECT_BINDER -> SuiCopyKey.LABEL_DIRECT_BINDER
        SuiFixedLabel.LEGACY_BROADCAST -> SuiCopyKey.LABEL_LEGACY_BROADCAST
        SuiFixedLabel.NATIVE_ISOLATED_MOUNTS -> SuiCopyKey.LABEL_NATIVE_ISOLATED_MOUNTS
        SuiFixedLabel.LEGACY_RAW_BINDER -> SuiCopyKey.LABEL_LEGACY_RAW_BINDER
        SuiFixedLabel.ORIGINAL_BINDER_TIMING -> SuiCopyKey.LABEL_ORIGINAL_BINDER_TIMING
        SuiFixedLabel.PAIRED_KERNEL_TIMING -> SuiCopyKey.LABEL_PAIRED_KERNEL_TIMING
        SuiFixedLabel.ISOLATED_COVERAGE -> SuiCopyKey.LABEL_ISOLATED_COVERAGE
        SuiFixedLabel.PASSIVE_COVERAGE -> SuiCopyKey.LABEL_PASSIVE_COVERAGE
        SuiFixedLabel.ISOLATED_SUI_BINDER -> SuiCopyKey.LABEL_ISOLATED_SUI_BINDER
        SuiFixedLabel.ISOLATED_LEGACY_RAW_BINDER -> SuiCopyKey.LABEL_ISOLATED_LEGACY_RAW_BINDER
        SuiFixedLabel.ISOLATED_LEGACY_SHIZUKU_BROADCAST -> SuiCopyKey.LABEL_ISOLATED_LEGACY_SHIZUKU_BROADCAST
        SuiFixedLabel.ISOLATED_PASSIVE_COVERAGE -> SuiCopyKey.LABEL_ISOLATED_PASSIVE_COVERAGE
        SuiFixedLabel.SUI_MOUNT_ARTIFACTS -> SuiCopyKey.LABEL_SUI_MOUNT_ARTIFACTS
        SuiFixedLabel.MOUNTINFO -> SuiCopyKey.LABEL_MOUNTINFO
        SuiFixedLabel.PROCESS_MAPPINGS -> SuiCopyKey.LABEL_PROCESS_MAPPINGS
        SuiFixedLabel.FILE_DESCRIPTORS -> SuiCopyKey.LABEL_FILE_DESCRIPTORS
        SuiFixedLabel.MOUNT_TABLE -> SuiCopyKey.LABEL_MOUNT_TABLE
        SuiFixedLabel.SELINUX_CONTEXT -> SuiCopyKey.LABEL_SELINUX_CONTEXT
        SuiFixedLabel.SUI_MANAGER -> SuiCopyKey.LABEL_SUI_MANAGER
    }

    private fun detailKey(kind: SuiDetailKind): SuiCopyKey = when (kind) {
        SuiDetailKind.ACTIVITY_MANAGER_UNAVAILABLE -> SuiCopyKey.DETAIL_ACTIVITY_MANAGER_UNAVAILABLE
        SuiDetailKind.DEADLINE_EXCEEDED -> SuiCopyKey.DETAIL_DEADLINE_EXCEEDED
        SuiDetailKind.SHIZUKU_TARGET_INSTALLED -> SuiCopyKey.DETAIL_SHIZUKU_TARGET_INSTALLED
        SuiDetailKind.BROADCAST_REJECTED -> SuiCopyKey.DETAIL_BROADCAST_REJECTED
        SuiDetailKind.NO_SERVER_CALLBACK -> SuiCopyKey.DETAIL_NO_SERVER_CALLBACK
        SuiDetailKind.CALLBACK_WITHOUT_BINDER -> SuiCopyKey.DETAIL_CALLBACK_WITHOUT_BINDER
        SuiDetailKind.SERVICE_DESCRIPTOR -> SuiCopyKey.DETAIL_SERVICE_DESCRIPTOR
        SuiDetailKind.UNEXPECTED_SERVICE_DESCRIPTOR -> SuiCopyKey.DETAIL_UNEXPECTED_SERVICE_DESCRIPTOR
        SuiDetailKind.DESCRIPTOR_DEADLINE_EXCEEDED -> SuiCopyKey.DETAIL_DESCRIPTOR_DEADLINE_EXCEEDED
        SuiDetailKind.NO_ROOT_MOUNT_RECORD -> SuiCopyKey.DETAIL_NO_ROOT_MOUNT_RECORD
        SuiDetailKind.NO_SUI_MOUNT_MARKER -> SuiCopyKey.DETAIL_NO_SUI_MOUNT_MARKER
        SuiDetailKind.MOUNTINFO_UNAVAILABLE -> SuiCopyKey.DETAIL_MOUNTINFO_UNAVAILABLE
        SuiDetailKind.NATIVE_SCAN_UNAVAILABLE -> SuiCopyKey.DETAIL_NATIVE_SCAN_UNAVAILABLE
        SuiDetailKind.UNEXPECTED_ISOLATED_UID -> SuiCopyKey.DETAIL_UNEXPECTED_ISOLATED_UID
        SuiDetailKind.UNSUPPORTED_AIDL_LAYOUT -> SuiCopyKey.DETAIL_UNSUPPORTED_AIDL_LAYOUT
        SuiDetailKind.TARGET_ABSENCE_UNVERIFIED_SKIPPED -> SuiCopyKey.DETAIL_TARGET_ABSENCE_UNVERIFIED_SKIPPED
        SuiDetailKind.ISOLATED_SERVICE_UNAVAILABLE -> SuiCopyKey.DETAIL_ISOLATED_SERVICE_UNAVAILABLE
        SuiDetailKind.ISOLATED_TRANSACTION_REJECTED -> SuiCopyKey.DETAIL_ISOLATED_TRANSACTION_REJECTED
        SuiDetailKind.INCOMPLETE_PASSIVE_STREAM -> SuiCopyKey.DETAIL_INCOMPLETE_PASSIVE_STREAM
        SuiDetailKind.INVALID_ISOLATED_RESULT_COUNT -> SuiCopyKey.DETAIL_INVALID_ISOLATED_RESULT_COUNT
        SuiDetailKind.UNEXPECTED_ISOLATED_RESULT_LABEL -> SuiCopyKey.DETAIL_UNEXPECTED_ISOLATED_RESULT_LABEL
        SuiDetailKind.TARGET_ABSENCE_UNVERIFIED -> SuiCopyKey.DETAIL_TARGET_ABSENCE_UNVERIFIED
        SuiDetailKind.PREVIOUS_TIMING_WORKER_RUNNING -> SuiCopyKey.DETAIL_PREVIOUS_TIMING_WORKER_RUNNING
        SuiDetailKind.TIMING_DEADLINE_EXCEEDED -> SuiCopyKey.DETAIL_TIMING_DEADLINE_EXCEEDED
    }

    private fun text(key: SuiCopyKey, vararg args: TextArg): UiText =
        UiText.Message(key, args.toList())
}
