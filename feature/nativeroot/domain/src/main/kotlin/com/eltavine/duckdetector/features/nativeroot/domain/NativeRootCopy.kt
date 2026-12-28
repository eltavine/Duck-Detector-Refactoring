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

package com.eltavine.duckdetector.features.nativeroot.domain

/** Domain identifiers accepted by typed feature copy: runtime copy plus native probe copy. */
sealed interface NativeRootTextKey

/** Feature-internal text descriptors used by data producers; presentation binds them to CopyKey. */
sealed interface UiText {
    data class Literal(val value: String) : UiText
    class Message(val key: NativeRootTextKey, val args: List<TextArg>) : UiText {
        constructor(key: NativeRootTextKey, vararg args: TextArg) : this(key, args.toList())
    }
    class Plural(val key: NativeRootTextKey, val count: Long, val args: List<TextArg>) : UiText {
        constructor(key: NativeRootTextKey, count: Long, vararg args: TextArg) : this(key, count, args.toList())
    }
}

sealed interface TextArg {
    data class Literal(val value: String) : TextArg
    data class Count(val value: Long) : TextArg
    data class Nested(val text: UiText) : TextArg
}

/** Producer-supplied stable finding kind; presentation maps only this enum, never finding text. */
enum class NativeRootFindingKind {
    RAW,
    KSU_SUPERCALL,
    KSU_SAFE_MODE,
    KERNELPATCH_SUPERKEY_READ,
    SYSTEM_CALL_FILTERED,
    SUPERCALL_TIMING_RATIO,
    STATX_UNAVAILABLE,
    STATX_OBSERVATION,
    PROCFS_ATIME,
    SUSFS_SIDE_CHANNEL,
    SETRESUID,
    KERNELSU_PRCTL,
    APP_PTY,
    NETLINK_MAC_LEAK,
    NETLINK_NEIGHBOR_LEAK,
    RTM_ACCEPTED,
    RTM_COVERAGE_LIMITED,
    APATCH_MINCORE,
    APATCH_TIMING,
    CGROUP_UID_MISMATCH,
    CGROUP_VISIBILITY,
    MOUNT_ANCHOR_DRIFT,
    MOUNT_NAMESPACE_DRIFT,
    KSU_MANAGER_MANIFEST,
    ROOT_MANAGER_PROCESS,
    UNEXPECTED_ROOT_PROCESS,
    SHELL_TMP_OWNER,
    SHELL_TMP_MODE,
    SHELL_TMP_INODE,
    TEMP_ROOT_ARTIFACT,
    TEMP_ROOT_CVE_ARTIFACT,
    LSPOSED_ROOT_CONTEXT,
}

/** Producer-side typed coverage semantics; presentation never inspects finding text. */
enum class NativeRootFindingCoverage { NONE, COVERAGE_LIMITED, UNAVAILABLE }
enum class NativeRootLegacyPtyOutcome { NONE, DETECTED, UNAVAILABLE }
enum class NativeRootPermissionBoundaryOutcome { NONE, ACCEPTED, COVERAGE_LIMITED }

data class NativeRootFindingCopy(val label: UiText, val value: UiText? = null, val detail: UiText? = null)
data class NativeRootMethodCopy(val label: UiText? = null, val summary: UiText, val detail: UiText)
