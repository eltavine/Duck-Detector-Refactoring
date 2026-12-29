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

package com.eltavine.duckdetector.features.sui.data.repository

import com.eltavine.duckdetector.features.sui.domain.SuiDetailArg
import com.eltavine.duckdetector.features.sui.domain.SuiDetailKind
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalDetail
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState

/**
 * Renders the canonical English text that stays in the detector model, export report and legacy
 * callers. Presentation derives localized text from the typed semantics instead of parsing this.
 */
internal fun SuiFixedLabel.canonical(): String = when (this) {
    SuiFixedLabel.DIRECT_BINDER -> "Sui Binder"
    SuiFixedLabel.LEGACY_BROADCAST -> "Legacy Shizuku broadcast"
    SuiFixedLabel.NATIVE_ISOLATED_MOUNTS -> "Native isolated Sui mounts"
    SuiFixedLabel.LEGACY_RAW_BINDER -> "Legacy raw Binder"
    SuiFixedLabel.ORIGINAL_BINDER_TIMING -> "Sui original Binder timing"
    SuiFixedLabel.PAIRED_KERNEL_TIMING -> "Sui paired AB/BA kernel timing (experimental)"
    SuiFixedLabel.ISOLATED_COVERAGE -> "Isolated coverage"
    SuiFixedLabel.PASSIVE_COVERAGE -> "Passive coverage"
    SuiFixedLabel.ISOLATED_SUI_BINDER -> "Isolated Sui Binder"
    SuiFixedLabel.ISOLATED_LEGACY_RAW_BINDER -> "Isolated legacy raw Binder"
    SuiFixedLabel.ISOLATED_LEGACY_SHIZUKU_BROADCAST -> "Isolated legacy Shizuku broadcast"
    SuiFixedLabel.ISOLATED_PASSIVE_COVERAGE -> "Isolated passive coverage"
    SuiFixedLabel.SUI_MOUNT_ARTIFACTS -> "Sui mount artifacts"
    SuiFixedLabel.MOUNTINFO -> "Mountinfo"
    SuiFixedLabel.PROCESS_MAPPINGS -> "Process mappings"
    SuiFixedLabel.FILE_DESCRIPTORS -> "File descriptors"
    SuiFixedLabel.MOUNT_TABLE -> "Mount table"
    SuiFixedLabel.SELINUX_CONTEXT -> "SELinux context"
    SuiFixedLabel.SUI_MANAGER -> "Sui manager"
}

internal fun fixedLabel(kind: SuiFixedLabel): SuiSignalLabel = SuiSignalLabel.Fixed(kind)

internal fun SuiSignalLabel.canonical(): String = when (this) {
    is SuiSignalLabel.Fixed -> kind.canonical()
    is SuiSignalLabel.RulePath -> path
    is SuiSignalLabel.Isolated -> "Isolated: ${inner.canonical()}"
    is SuiSignalLabel.Raw -> text
}

internal fun SuiDetailArg.canonical(): String = when (this) {
    is SuiDetailArg.Raw -> value
    is SuiDetailArg.Count -> value.toString()
}

private fun SuiDetailKind.template(): String = when (this) {
    SuiDetailKind.ACTIVITY_MANAGER_UNAVAILABLE -> "ActivityManager Binder unavailable"
    SuiDetailKind.DEADLINE_EXCEEDED -> "Deadline exceeded"
    SuiDetailKind.SHIZUKU_TARGET_INSTALLED -> "Shizuku target installed; request skipped"
    SuiDetailKind.BROADCAST_REJECTED -> "Framework rejected broadcast: %1\$s"
    SuiDetailKind.NO_SERVER_CALLBACK -> "No system-server callback within 1200 ms"
    SuiDetailKind.CALLBACK_WITHOUT_BINDER -> "Callback did not contain a Binder"
    SuiDetailKind.SERVICE_DESCRIPTOR -> "Service descriptor: %1\$s"
    SuiDetailKind.UNEXPECTED_SERVICE_DESCRIPTOR -> "Unexpected service descriptor: %1\$s"
    SuiDetailKind.DESCRIPTOR_DEADLINE_EXCEEDED -> "Descriptor deadline exceeded"
    SuiDetailKind.NO_ROOT_MOUNT_RECORD -> "No root mount record in current process mountinfo"
    SuiDetailKind.NO_SUI_MOUNT_MARKER -> "No exact Sui mount marker in the current process"
    SuiDetailKind.MOUNTINFO_UNAVAILABLE -> "Current process mountinfo unavailable"
    SuiDetailKind.NATIVE_SCAN_UNAVAILABLE -> "Native Sui-specific scan not available"
    SuiDetailKind.UNEXPECTED_ISOLATED_UID -> "Unexpected isolated UID: %1\$s"
    SuiDetailKind.UNSUPPORTED_AIDL_LAYOUT -> "Unsupported AIDL transaction layout"
    SuiDetailKind.TARGET_ABSENCE_UNVERIFIED_SKIPPED -> "Target package absence not verified; request skipped"
    SuiDetailKind.ISOLATED_SERVICE_UNAVAILABLE -> "Isolated service connection unavailable"
    SuiDetailKind.ISOLATED_TRANSACTION_REJECTED -> "Isolated service rejected transaction"
    SuiDetailKind.INCOMPLETE_PASSIVE_STREAM -> "Incomplete passive evidence stream"
    SuiDetailKind.INVALID_ISOLATED_RESULT_COUNT -> "Invalid isolated result count: %1\$s"
    SuiDetailKind.UNEXPECTED_ISOLATED_RESULT_LABEL -> "Unexpected isolated result label"
    SuiDetailKind.TARGET_ABSENCE_UNVERIFIED -> "Target absence not verified"
    SuiDetailKind.PREVIOUS_TIMING_WORKER_RUNNING -> "Previous timing worker is still running"
    SuiDetailKind.TIMING_DEADLINE_EXCEEDED -> "Timing deadline exceeded"
}

internal fun SuiDetailKind.canonical(args: List<SuiDetailArg> = emptyList()): String {
    var rendered = template()
    args.forEachIndexed { index, arg ->
        rendered = rendered.replace("%${index + 1}\$s", arg.canonical())
    }
    return rendered
}

internal fun SuiSignalDetail.canonical(): String = when (this) {
    is SuiSignalDetail.Raw -> text
    is SuiSignalDetail.Message -> kind.canonical(args)
    is SuiSignalDetail.AppendDescriptor ->
        "${base.canonical()}; ${descriptor.canonical()}"
    is SuiSignalDetail.AppendElapsed ->
        "${base.canonical()}; elapsedMs=$elapsedMillis"
    is SuiSignalDetail.IsolatedUid ->
        "uid=$uid; ${inner.canonical()}"
}

internal fun rawDetail(text: String): SuiSignalDetail = SuiSignalDetail.Raw(text)

internal fun messageDetail(kind: SuiDetailKind, vararg args: SuiDetailArg): SuiSignalDetail =
    SuiSignalDetail.Message(kind, args.toList())

internal fun rawArg(value: String): SuiDetailArg = SuiDetailArg.Raw(value)

internal fun typedSignal(
    label: SuiSignalLabel,
    detail: SuiSignalDetail,
    state: SuiSignalState = SuiSignalState.DETECTED,
    group: SuiSignalGroup = SuiSignalGroup.COVERAGE,
): SuiSignal = SuiSignal(
    label = label.canonical(),
    detail = detail.canonical(),
    state = state,
    group = group,
    labelSemantics = label,
    detailSemantics = detail,
)
