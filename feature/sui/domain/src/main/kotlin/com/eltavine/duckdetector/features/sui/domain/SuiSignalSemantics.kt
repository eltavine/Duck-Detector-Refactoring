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

package com.eltavine.duckdetector.features.sui.domain

/**
 * Typed origin of a signal label. Structured probes attach this alongside the canonical English
 * [SuiSignal.label], so presentation can localize authored text without inspecting that string.
 */
sealed interface SuiSignalLabel {
    data class Fixed(val kind: SuiFixedLabel) : SuiSignalLabel
    data class RulePath(val path: String) : SuiSignalLabel
    data class Isolated(val inner: SuiSignalLabel) : SuiSignalLabel
    data class Raw(val text: String) : SuiSignalLabel
}

/** Authored SUI signal labels, independent of wording in any resource catalog. */
enum class SuiFixedLabel {
    DIRECT_BINDER,
    LEGACY_BROADCAST,
    NATIVE_ISOLATED_MOUNTS,
    LEGACY_RAW_BINDER,
    ORIGINAL_BINDER_TIMING,
    PAIRED_KERNEL_TIMING,
    ISOLATED_COVERAGE,
    PASSIVE_COVERAGE,
    ISOLATED_SUI_BINDER,
    ISOLATED_LEGACY_RAW_BINDER,
    ISOLATED_LEGACY_SHIZUKU_BROADCAST,
    ISOLATED_PASSIVE_COVERAGE,
    SUI_MOUNT_ARTIFACTS,
    MOUNTINFO,
    PROCESS_MAPPINGS,
    FILE_DESCRIPTORS,
    MOUNT_TABLE,
    SELINUX_CONTEXT,
    SUI_MANAGER,
}

/**
 * Typed origin of a signal detail. Raw technical evidence keeps its original bytes; only authored
 * messages carry a [SuiDetailKind] and typed arguments.
 */
sealed interface SuiSignalDetail {
    data class Raw(val text: String) : SuiSignalDetail
    data class Message(
        val kind: SuiDetailKind,
        val args: List<SuiDetailArg> = emptyList(),
    ) : SuiSignalDetail

    data class AppendDescriptor(
        val base: SuiSignalDetail,
        val descriptor: SuiSignalDetail,
    ) : SuiSignalDetail

    data class AppendElapsed(
        val base: SuiSignalDetail,
        val elapsedMillis: Long,
    ) : SuiSignalDetail

    data class IsolatedUid(
        val uid: Int,
        val inner: SuiSignalDetail,
    ) : SuiSignalDetail
}

/** Authored SUI detail sentences and composition templates. */
enum class SuiDetailKind {
    ACTIVITY_MANAGER_UNAVAILABLE,
    DEADLINE_EXCEEDED,
    SHIZUKU_TARGET_INSTALLED,
    BROADCAST_REJECTED,
    NO_SERVER_CALLBACK,
    CALLBACK_WITHOUT_BINDER,
    SERVICE_DESCRIPTOR,
    UNEXPECTED_SERVICE_DESCRIPTOR,
    DESCRIPTOR_DEADLINE_EXCEEDED,
    NO_ROOT_MOUNT_RECORD,
    NO_SUI_MOUNT_MARKER,
    MOUNTINFO_UNAVAILABLE,
    NATIVE_SCAN_UNAVAILABLE,
    UNEXPECTED_ISOLATED_UID,
    UNSUPPORTED_AIDL_LAYOUT,
    TARGET_ABSENCE_UNVERIFIED_SKIPPED,
    ISOLATED_SERVICE_UNAVAILABLE,
    ISOLATED_TRANSACTION_REJECTED,
    INCOMPLETE_PASSIVE_STREAM,
    INVALID_ISOLATED_RESULT_COUNT,
    UNEXPECTED_ISOLATED_RESULT_LABEL,
    TARGET_ABSENCE_UNVERIFIED,
    PREVIOUS_TIMING_WORKER_RUNNING,
    TIMING_DEADLINE_EXCEEDED,
}

/** A typed interpolation argument: technical text stays literal, counts stay countable. */
sealed interface SuiDetailArg {
    data class Raw(val value: String) : SuiDetailArg
    data class Count(val value: Long) : SuiDetailArg
}
