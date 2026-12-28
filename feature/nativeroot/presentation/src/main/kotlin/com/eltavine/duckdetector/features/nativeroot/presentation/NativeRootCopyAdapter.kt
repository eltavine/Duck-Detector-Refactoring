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

import com.eltavine.duckdetector.core.copy.CopyKey

import com.eltavine.duckdetector.core.copy.TextArg as CopyArg
import com.eltavine.duckdetector.core.copy.UiText as CopyUiText
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg as DomainArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText as DomainUiText
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootCopyKey

internal fun NativeRootCopyId.toCopyKey(): NativeRootCopyKey = when (this) {
        NativeRootCopyId.TITLE -> NativeRootCopyKey.TITLE
        NativeRootCopyId.SUBTITLE_LOADING -> NativeRootCopyKey.SUBTITLE_LOADING
        NativeRootCopyId.SUBTITLE_FAILED -> NativeRootCopyKey.SUBTITLE_FAILED
        NativeRootCopyId.SUBTITLE_UNAVAILABLE -> NativeRootCopyKey.SUBTITLE_UNAVAILABLE
        NativeRootCopyId.SUBTITLE_READY -> NativeRootCopyKey.SUBTITLE_READY
        NativeRootCopyId.VERDICT_LOADING -> NativeRootCopyKey.VERDICT_LOADING
        NativeRootCopyId.VERDICT_FAILED -> NativeRootCopyKey.VERDICT_FAILED
        NativeRootCopyId.VERDICT_CVE -> NativeRootCopyKey.VERDICT_CVE
        NativeRootCopyId.VERDICT_TEMP_ROOT -> NativeRootCopyKey.VERDICT_TEMP_ROOT
        NativeRootCopyId.VERDICT_KSU_APATCH -> NativeRootCopyKey.VERDICT_KSU_APATCH
        NativeRootCopyId.VERDICT_SELF_SU -> NativeRootCopyKey.VERDICT_SELF_SU
        NativeRootCopyId.VERDICT_KSU_SUPERCALL -> NativeRootCopyKey.VERDICT_KSU_SUPERCALL
        NativeRootCopyId.VERDICT_KSU_PRCTL -> NativeRootCopyKey.VERDICT_KSU_PRCTL
        NativeRootCopyId.VERDICT_KSU -> NativeRootCopyKey.VERDICT_KSU
        NativeRootCopyId.VERDICT_APATCH -> NativeRootCopyKey.VERDICT_APATCH
        NativeRootCopyId.VERDICT_MAGISK -> NativeRootCopyKey.VERDICT_MAGISK
        NativeRootCopyId.VERDICT_ROOT -> NativeRootCopyKey.VERDICT_ROOT
        NativeRootCopyId.VERDICT_KSU_TIMING -> NativeRootCopyKey.VERDICT_KSU_TIMING
        NativeRootCopyId.VERDICT_DANGER_COUNT -> NativeRootCopyKey.VERDICT_DANGER_COUNT
        NativeRootCopyId.VERDICT_MOUNT_ANCHOR_DRIFT -> NativeRootCopyKey.VERDICT_MOUNT_ANCHOR_DRIFT
        NativeRootCopyId.VERDICT_MOUNT_DRIFT_REVIEW -> NativeRootCopyKey.VERDICT_MOUNT_DRIFT_REVIEW
        NativeRootCopyId.VERDICT_KSU_MANAGER_TRAITS -> NativeRootCopyKey.VERDICT_KSU_MANAGER_TRAITS
        NativeRootCopyId.VERDICT_KSU_MANAGER_PKG -> NativeRootCopyKey.VERDICT_KSU_MANAGER_PKG
        NativeRootCopyId.VERDICT_WARNING_COUNT -> NativeRootCopyKey.VERDICT_WARNING_COUNT
        NativeRootCopyId.VERDICT_SRCU_TIMING -> NativeRootCopyKey.VERDICT_SRCU_TIMING
        NativeRootCopyId.VERDICT_KSU_TIMING_REPEAT -> NativeRootCopyKey.VERDICT_KSU_TIMING_REPEAT
        NativeRootCopyId.VERDICT_WRAPPER_LEAK -> NativeRootCopyKey.VERDICT_WRAPPER_LEAK
        NativeRootCopyId.VERDICT_UNAVAILABLE -> NativeRootCopyKey.VERDICT_UNAVAILABLE
        NativeRootCopyId.VERDICT_CORE_REDUCED -> NativeRootCopyKey.VERDICT_CORE_REDUCED
        NativeRootCopyId.VERDICT_REDUCED -> NativeRootCopyKey.VERDICT_REDUCED
        NativeRootCopyId.VERDICT_CLEAR -> NativeRootCopyKey.VERDICT_CLEAR
        NativeRootCopyId.SUMMARY_LOADING -> NativeRootCopyKey.SUMMARY_LOADING
        NativeRootCopyId.SUMMARY_FAILED_FALLBACK -> NativeRootCopyKey.SUMMARY_FAILED_FALLBACK
        NativeRootCopyId.SUMMARY_DANGER_TIMING -> NativeRootCopyKey.SUMMARY_DANGER_TIMING
        NativeRootCopyId.SUMMARY_DANGER -> NativeRootCopyKey.SUMMARY_DANGER
        NativeRootCopyId.SUMMARY_WARNING -> NativeRootCopyKey.SUMMARY_WARNING
        NativeRootCopyId.SUMMARY_SRCU -> NativeRootCopyKey.SUMMARY_SRCU
        NativeRootCopyId.SUMMARY_KSU_TIMING -> NativeRootCopyKey.SUMMARY_KSU_TIMING
        NativeRootCopyId.SUMMARY_WRAPPER -> NativeRootCopyKey.SUMMARY_WRAPPER
        NativeRootCopyId.SUMMARY_UNAVAILABLE -> NativeRootCopyKey.SUMMARY_UNAVAILABLE
        NativeRootCopyId.SUMMARY_CORE_REDUCED -> NativeRootCopyKey.SUMMARY_CORE_REDUCED
        NativeRootCopyId.SUMMARY_REDUCED -> NativeRootCopyKey.SUMMARY_REDUCED
        NativeRootCopyId.SUMMARY_CLEAN -> NativeRootCopyKey.SUMMARY_CLEAN
        NativeRootCopyId.SUMMARY_APPEND_BLOCKED -> NativeRootCopyKey.SUMMARY_APPEND_BLOCKED
        NativeRootCopyId.SUMMARY_APPEND_NOT_ATTEMPTED -> NativeRootCopyKey.SUMMARY_APPEND_NOT_ATTEMPTED
        NativeRootCopyId.FACT_FLAGS -> NativeRootCopyKey.FACT_FLAGS
        NativeRootCopyId.FACT_DIRECT -> NativeRootCopyKey.FACT_DIRECT
        NativeRootCopyId.FACT_KERNEL -> NativeRootCopyKey.FACT_KERNEL
        NativeRootCopyId.FACT_RUNTIME -> NativeRootCopyKey.FACT_RUNTIME
        NativeRootCopyId.VALUE_PENDING -> NativeRootCopyKey.VALUE_PENDING
        NativeRootCopyId.VALUE_ERROR -> NativeRootCopyKey.VALUE_ERROR
        NativeRootCopyId.VALUE_FAILED -> NativeRootCopyKey.VALUE_FAILED
        NativeRootCopyId.VALUE_NONE -> NativeRootCopyKey.VALUE_NONE
        NativeRootCopyId.VALUE_NA -> NativeRootCopyKey.VALUE_NA
        NativeRootCopyId.VALUE_LIMITED -> NativeRootCopyKey.VALUE_LIMITED
        NativeRootCopyId.VALUE_CLEAN -> NativeRootCopyKey.VALUE_CLEAN
        NativeRootCopyId.VALUE_UNAVAILABLE -> NativeRootCopyKey.VALUE_UNAVAILABLE
        NativeRootCopyId.VALUE_BLOCKED -> NativeRootCopyKey.VALUE_BLOCKED
        NativeRootCopyId.VALUE_BLOCKED_BY_SECCOMP -> NativeRootCopyKey.VALUE_BLOCKED_BY_SECCOMP
        NativeRootCopyId.VALUE_PRESENT -> NativeRootCopyKey.VALUE_PRESENT
        NativeRootCopyId.VALUE_SCOPED -> NativeRootCopyKey.VALUE_SCOPED
        NativeRootCopyId.VALUE_LOADED -> NativeRootCopyKey.VALUE_LOADED
        NativeRootCopyId.VALUE_DETECTED -> NativeRootCopyKey.VALUE_DETECTED
        NativeRootCopyId.VALUE_NORMAL -> NativeRootCopyKey.VALUE_NORMAL
        NativeRootCopyId.VALUE_OBSERVATIONS -> NativeRootCopyKey.VALUE_OBSERVATIONS
        NativeRootCopyId.VALUE_FAMILIES_MORE -> NativeRootCopyKey.VALUE_FAMILIES_MORE
        NativeRootCopyId.ROW_KSU_SUPERCALL -> NativeRootCopyKey.ROW_KSU_SUPERCALL
        NativeRootCopyId.ROW_KERNELSU_PRCTL -> NativeRootCopyKey.ROW_KERNELSU_PRCTL
        NativeRootCopyId.ROW_KSU_FACCESSAT -> NativeRootCopyKey.ROW_KSU_FACCESSAT
        NativeRootCopyId.ROW_SUSFS -> NativeRootCopyKey.ROW_SUSFS
        NativeRootCopyId.ROW_SELF_PROCESS_IOC -> NativeRootCopyKey.ROW_SELF_PROCESS_IOC
        NativeRootCopyId.ROW_ISOLATED_MOUNT_DRIFT -> NativeRootCopyKey.ROW_ISOLATED_MOUNT_DRIFT
        NativeRootCopyId.ROW_THRONE_HUNT -> NativeRootCopyKey.ROW_THRONE_HUNT
        NativeRootCopyId.ROW_MANAGER_FINGERPRINT -> NativeRootCopyKey.ROW_MANAGER_FINGERPRINT
        NativeRootCopyId.ROW_RUNTIME_PATHS -> NativeRootCopyKey.ROW_RUNTIME_PATHS
        NativeRootCopyId.ROW_ROOT_PROCESSES -> NativeRootCopyKey.ROW_ROOT_PROCESSES
        NativeRootCopyId.ROW_CGROUP_LEAKAGE -> NativeRootCopyKey.ROW_CGROUP_LEAKAGE
        NativeRootCopyId.ROW_KERNEL_SYMBOLS -> NativeRootCopyKey.ROW_KERNEL_SYMBOLS
        NativeRootCopyId.ROW_KERNEL_MODULES -> NativeRootCopyKey.ROW_KERNEL_MODULES
        NativeRootCopyId.ROW_KERNEL_IDENTITY -> NativeRootCopyKey.ROW_KERNEL_IDENTITY
        NativeRootCopyId.ROW_ROOT_PROPERTIES -> NativeRootCopyKey.ROW_ROOT_PROPERTIES
        NativeRootCopyId.ROW_KSU_BLOCKED_DETAIL -> NativeRootCopyKey.ROW_KSU_BLOCKED_DETAIL
        NativeRootCopyId.IMPACT_LOADING -> NativeRootCopyKey.IMPACT_LOADING
        NativeRootCopyId.IMPACT_FAILED_FALLBACK -> NativeRootCopyKey.IMPACT_FAILED_FALLBACK
        NativeRootCopyId.IMPACT_DANGER_TIMING -> NativeRootCopyKey.IMPACT_DANGER_TIMING
        NativeRootCopyId.IMPACT_DANGER -> NativeRootCopyKey.IMPACT_DANGER
        NativeRootCopyId.IMPACT_WARNING -> NativeRootCopyKey.IMPACT_WARNING
        NativeRootCopyId.IMPACT_SRCU -> NativeRootCopyKey.IMPACT_SRCU
        NativeRootCopyId.IMPACT_KSU_TIMING -> NativeRootCopyKey.IMPACT_KSU_TIMING
        NativeRootCopyId.IMPACT_WRAPPER -> NativeRootCopyKey.IMPACT_WRAPPER
        NativeRootCopyId.IMPACT_REDUCED -> NativeRootCopyKey.IMPACT_REDUCED
        NativeRootCopyId.IMPACT_CLEAN -> NativeRootCopyKey.IMPACT_CLEAN
        NativeRootCopyId.IMPACT_SUPPORT_REDUCED -> NativeRootCopyKey.IMPACT_SUPPORT_REDUCED
        NativeRootCopyId.IMPACT_SUPPORT_CLEAN -> NativeRootCopyKey.IMPACT_SUPPORT_CLEAN
        NativeRootCopyId.IMPACT_SUPPORT_UNAVAILABLE -> NativeRootCopyKey.IMPACT_SUPPORT_UNAVAILABLE
        NativeRootCopyId.SCAN_PATHS_CHECKED -> NativeRootCopyKey.SCAN_PATHS_CHECKED
        NativeRootCopyId.SCAN_PATHS_WITH_DENIED -> NativeRootCopyKey.SCAN_PATHS_WITH_DENIED
        NativeRootCopyId.SCAN_PATH_HITS -> NativeRootCopyKey.SCAN_PATH_HITS
        NativeRootCopyId.SCAN_PROC_CHECKED -> NativeRootCopyKey.SCAN_PROC_CHECKED
        NativeRootCopyId.SCAN_PROC_DENIED -> NativeRootCopyKey.SCAN_PROC_DENIED
        NativeRootCopyId.SCAN_PROC_HITS -> NativeRootCopyKey.SCAN_PROC_HITS
        NativeRootCopyId.SCAN_SELF_CONTEXT -> NativeRootCopyKey.SCAN_SELF_CONTEXT
        NativeRootCopyId.SCAN_SELF_DRIVER_FDS -> NativeRootCopyKey.SCAN_SELF_DRIVER_FDS
        NativeRootCopyId.SCAN_SELF_WRAPPER_FDS -> NativeRootCopyKey.SCAN_SELF_WRAPPER_FDS
        NativeRootCopyId.SCAN_MAIN_MNT_NS -> NativeRootCopyKey.SCAN_MAIN_MNT_NS
        NativeRootCopyId.SCAN_ISOLATED_MNT_NS -> NativeRootCopyKey.SCAN_ISOLATED_MNT_NS
        NativeRootCopyId.SCAN_MOUNT_DRIFT_HITS -> NativeRootCopyKey.SCAN_MOUNT_DRIFT_HITS
        NativeRootCopyId.SCAN_MOUNT_ANCHOR_DRIFTS -> NativeRootCopyKey.SCAN_MOUNT_ANCHOR_DRIFTS
        NativeRootCopyId.SCAN_MANAGER_PACKAGE -> NativeRootCopyKey.SCAN_MANAGER_PACKAGE
        NativeRootCopyId.SCAN_MANAGER_TRAITS -> NativeRootCopyKey.SCAN_MANAGER_TRAITS
        NativeRootCopyId.SCAN_THRONE_HUNT -> NativeRootCopyKey.SCAN_THRONE_HUNT
        NativeRootCopyId.SCAN_THRONE_HUNT_COUNTERS -> NativeRootCopyKey.SCAN_THRONE_HUNT_COUNTERS
        NativeRootCopyId.SCAN_CGROUP_PATHS -> NativeRootCopyKey.SCAN_CGROUP_PATHS
        NativeRootCopyId.SCAN_CGROUP_VISIBLE -> NativeRootCopyKey.SCAN_CGROUP_VISIBLE
        NativeRootCopyId.SCAN_CGROUP_PROC -> NativeRootCopyKey.SCAN_CGROUP_PROC
        NativeRootCopyId.SCAN_CGROUP_DENIED -> NativeRootCopyKey.SCAN_CGROUP_DENIED
        NativeRootCopyId.SCAN_CGROUP_HITS -> NativeRootCopyKey.SCAN_CGROUP_HITS
        NativeRootCopyId.SCAN_KERNEL_SOURCES -> NativeRootCopyKey.SCAN_KERNEL_SOURCES
        NativeRootCopyId.SCAN_KERNEL_HITS -> NativeRootCopyKey.SCAN_KERNEL_HITS
        NativeRootCopyId.SCAN_PROPERTIES_CHECKED -> NativeRootCopyKey.SCAN_PROPERTIES_CHECKED
        NativeRootCopyId.SCAN_PROPERTY_HITS -> NativeRootCopyKey.SCAN_PROPERTY_HITS
        NativeRootCopyId.SCAN_TEMP_ROOT_CHECKED -> NativeRootCopyKey.SCAN_TEMP_ROOT_CHECKED
        NativeRootCopyId.SCAN_TEMP_ROOT_HITS -> NativeRootCopyKey.SCAN_TEMP_ROOT_HITS
        NativeRootCopyId.SCAN_NATIVE_LIBRARY -> NativeRootCopyKey.SCAN_NATIVE_LIBRARY
        NativeRootCopyId.SCAN_HUNT_WATCH_DENIED -> NativeRootCopyKey.SCAN_HUNT_WATCH_DENIED
        NativeRootCopyId.SCAN_HUNT_NO_EVENTS -> NativeRootCopyKey.SCAN_HUNT_NO_EVENTS
        NativeRootCopyId.SCAN_HUNT_OPEN_ACCESS -> NativeRootCopyKey.SCAN_HUNT_OPEN_ACCESS
        NativeRootCopyId.SCAN_HUNT_COUNTERS -> NativeRootCopyKey.SCAN_HUNT_COUNTERS
        NativeRootCopyId.SCAN_HUNT_DETAIL -> NativeRootCopyKey.SCAN_HUNT_DETAIL
        NativeRootCopyId.SCAN_HUNT_COUNTER_DETAIL -> NativeRootCopyKey.SCAN_HUNT_COUNTER_DETAIL
        NativeRootCopyId.SCAN_MANAGER_TRAITS_VALUE -> NativeRootCopyKey.SCAN_MANAGER_TRAITS_VALUE
        NativeRootCopyId.PLURAL_ANCHOR_COUNT -> NativeRootCopyKey.PLURAL_ANCHOR_COUNT
        NativeRootCopyId.PLURAL_DRIFT_HIT_COUNT -> NativeRootCopyKey.PLURAL_DRIFT_HIT_COUNT
        NativeRootCopyId.PLURAL_HIT_COUNT -> NativeRootCopyKey.PLURAL_HIT_COUNT
        NativeRootCopyId.PLURAL_SOURCE_COUNT -> NativeRootCopyKey.PLURAL_SOURCE_COUNT
        NativeRootCopyId.PLURAL_UNATTRIBUTED_EVENT_COUNT -> NativeRootCopyKey.PLURAL_UNATTRIBUTED_EVENT_COUNT
        NativeRootCopyId.PLURAL_DIRECT_COUNT -> NativeRootCopyKey.PLURAL_DIRECT_COUNT
        NativeRootCopyId.PLURAL_INDIRECT_COUNT -> NativeRootCopyKey.PLURAL_INDIRECT_COUNT
        NativeRootCopyId.METHOD_INIT_RC_TIMING_LABEL -> NativeRootCopyKey.METHOD_INIT_RC_TIMING_LABEL
        NativeRootCopyId.M_SUPERCALL_VERSION -> NativeRootCopyKey.M_SUPERCALL_VERSION
        NativeRootCopyId.M_PARTIAL_COVERAGE -> NativeRootCopyKey.M_PARTIAL_COVERAGE
        NativeRootCopyId.M_RATIO_ELEVATED -> NativeRootCopyKey.M_RATIO_ELEVATED
        NativeRootCopyId.M_RATIO_BELOW -> NativeRootCopyKey.M_RATIO_BELOW
        NativeRootCopyId.M_UID_CHANGED -> NativeRootCopyKey.M_UID_CHANGED
        NativeRootCopyId.M_SU_DOMAIN -> NativeRootCopyKey.M_SU_DOMAIN
        NativeRootCopyId.M_FD_RESIDUE -> NativeRootCopyKey.M_FD_RESIDUE
        NativeRootCopyId.M_TRAITS_VALUE -> NativeRootCopyKey.M_TRAITS_VALUE
        NativeRootCopyId.M_SAFE_MODE_ENABLED -> NativeRootCopyKey.M_SAFE_MODE_ENABLED
        NativeRootCopyId.M_SAFE_MODE_DISABLED -> NativeRootCopyKey.M_SAFE_MODE_DISABLED
        NativeRootCopyId.M_SUPERCALL_DETAIL_BLOCKED -> NativeRootCopyKey.M_SUPERCALL_DETAIL_BLOCKED
        NativeRootCopyId.M_SUPERCALL_DETAIL_HIT -> NativeRootCopyKey.M_SUPERCALL_DETAIL_HIT
        NativeRootCopyId.M_SUPERCALL_DETAIL_CLEAN -> NativeRootCopyKey.M_SUPERCALL_DETAIL_CLEAN
        NativeRootCopyId.M_SUPERCALL_DETAIL_UNAVAILABLE -> NativeRootCopyKey.M_SUPERCALL_DETAIL_UNAVAILABLE
        NativeRootCopyId.M_NR_SUPERCALL_DETAIL -> NativeRootCopyKey.M_NR_SUPERCALL_DETAIL
        NativeRootCopyId.M_SUPERKEY_DETAIL -> NativeRootCopyKey.M_SUPERKEY_DETAIL
        NativeRootCopyId.M_DEVPTS_DETAIL -> NativeRootCopyKey.M_DEVPTS_DETAIL
        NativeRootCopyId.M_DEVPTS_NOTE_NO_SAMPLE -> NativeRootCopyKey.M_DEVPTS_NOTE_NO_SAMPLE
        NativeRootCopyId.M_DEVPTS_NOTE_PARTIAL -> NativeRootCopyKey.M_DEVPTS_NOTE_PARTIAL
        NativeRootCopyId.M_DEVPTS_BINDER_LINE -> NativeRootCopyKey.M_DEVPTS_BINDER_LINE
        NativeRootCopyId.M_PERMISSION_BOUNDARY_DETAIL -> NativeRootCopyKey.M_PERMISSION_BOUNDARY_DETAIL
        NativeRootCopyId.M_PRCTL_DETAIL -> NativeRootCopyKey.M_PRCTL_DETAIL
        NativeRootCopyId.M_SUSFS_DETAIL -> NativeRootCopyKey.M_SUSFS_DETAIL
        NativeRootCopyId.M_SUSFS_DETAIL_RESULT -> NativeRootCopyKey.M_SUSFS_DETAIL_RESULT
        NativeRootCopyId.M_SELF_IOC_DETAIL -> NativeRootCopyKey.M_SELF_IOC_DETAIL
        NativeRootCopyId.M_SELF_IOC_DETAIL_WITH_CONTEXT -> NativeRootCopyKey.M_SELF_IOC_DETAIL_WITH_CONTEXT
        NativeRootCopyId.M_MOUNT_DRIFT_DETAIL -> NativeRootCopyKey.M_MOUNT_DRIFT_DETAIL
        NativeRootCopyId.M_MOUNT_DRIFT_DETAIL_RAW -> NativeRootCopyKey.M_MOUNT_DRIFT_DETAIL_RAW
        NativeRootCopyId.M_MANAGER_FP_DETAIL -> NativeRootCopyKey.M_MANAGER_FP_DETAIL
        NativeRootCopyId.M_MANAGER_FP_DETAIL_RAW -> NativeRootCopyKey.M_MANAGER_FP_DETAIL_RAW
        NativeRootCopyId.M_THRONE_HUNT_DETAIL -> NativeRootCopyKey.M_THRONE_HUNT_DETAIL
        NativeRootCopyId.M_RUNTIME_DETAIL -> NativeRootCopyKey.M_RUNTIME_DETAIL
        NativeRootCopyId.M_SECTION_SHELL_TMP -> NativeRootCopyKey.M_SECTION_SHELL_TMP
        NativeRootCopyId.M_SECTION_PROCESS_AUDIT -> NativeRootCopyKey.M_SECTION_PROCESS_AUDIT
        NativeRootCopyId.M_SECTION_CGROUP_AUDIT -> NativeRootCopyKey.M_SECTION_CGROUP_AUDIT
        NativeRootCopyId.M_SECTION_MOUNT_DRIFT -> NativeRootCopyKey.M_SECTION_MOUNT_DRIFT
        NativeRootCopyId.M_SECTION_MANAGER_FP -> NativeRootCopyKey.M_SECTION_MANAGER_FP
        NativeRootCopyId.M_CGROUP_DETAIL -> NativeRootCopyKey.M_CGROUP_DETAIL
        NativeRootCopyId.M_KERNEL_TRACES_DETAIL -> NativeRootCopyKey.M_KERNEL_TRACES_DETAIL
        NativeRootCopyId.M_PROPERTY_DETAIL -> NativeRootCopyKey.M_PROPERTY_DETAIL
        NativeRootCopyId.M_TEMP_ROOT_DETAIL -> NativeRootCopyKey.M_TEMP_ROOT_DETAIL
        NativeRootCopyId.M_NATIVE_LIBRARY_DETAIL -> NativeRootCopyKey.M_NATIVE_LIBRARY_DETAIL
        NativeRootCopyId.M_SIGNAL_SUMMARY_DETAIL -> NativeRootCopyKey.M_SIGNAL_SUMMARY_DETAIL
        NativeRootCopyId.WRAPPER_SUMMARY_NOT_EVALUATED -> NativeRootCopyKey.WRAPPER_SUMMARY_NOT_EVALUATED
        NativeRootCopyId.WRAPPER_SUMMARY_NO_CANDIDATE -> NativeRootCopyKey.WRAPPER_SUMMARY_NO_CANDIDATE
        NativeRootCopyId.WRAPPER_SUMMARY_PERMISSION_LIMITED -> NativeRootCopyKey.WRAPPER_SUMMARY_PERMISSION_LIMITED
        NativeRootCopyId.WRAPPER_SUMMARY_NO_PATTERN -> NativeRootCopyKey.WRAPPER_SUMMARY_NO_PATTERN
        NativeRootCopyId.WRAPPER_SUMMARY_INCONCLUSIVE -> NativeRootCopyKey.WRAPPER_SUMMARY_INCONCLUSIVE
        NativeRootCopyId.WRAPPER_SUMMARY_UNAVAILABLE -> NativeRootCopyKey.WRAPPER_SUMMARY_UNAVAILABLE
        NativeRootCopyId.WRAPPER_DETAIL -> NativeRootCopyKey.WRAPPER_DETAIL
        NativeRootCopyId.INITRC_VALUE_NOT_RUN -> NativeRootCopyKey.INITRC_VALUE_NOT_RUN
        NativeRootCopyId.INITRC_VALUE_UNSUPPORTED_ABI -> NativeRootCopyKey.INITRC_VALUE_UNSUPPORTED_ABI
        NativeRootCopyId.INITRC_VALUE_REPEATABLE -> NativeRootCopyKey.INITRC_VALUE_REPEATABLE
        NativeRootCopyId.INITRC_VALUE_NOT_REPEATABLE -> NativeRootCopyKey.INITRC_VALUE_NOT_REPEATABLE
        NativeRootCopyId.INITRC_VALUE_INCONCLUSIVE -> NativeRootCopyKey.INITRC_VALUE_INCONCLUSIVE
        NativeRootCopyId.INITRC_VALUE_TIMED_OUT -> NativeRootCopyKey.INITRC_VALUE_TIMED_OUT
        NativeRootCopyId.INITRC_VALUE_CLEANUP_FAILED -> NativeRootCopyKey.INITRC_VALUE_CLEANUP_FAILED
        NativeRootCopyId.INITRC_DETAIL -> NativeRootCopyKey.INITRC_DETAIL
        NativeRootCopyId.SRCU_VALUE_NOT_REQUESTED -> NativeRootCopyKey.SRCU_VALUE_NOT_REQUESTED
        NativeRootCopyId.SRCU_VALUE_UNSUPPORTED_ANDROID -> NativeRootCopyKey.SRCU_VALUE_UNSUPPORTED_ANDROID
        NativeRootCopyId.SRCU_VALUE_UNSUPPORTED_KERNEL -> NativeRootCopyKey.SRCU_VALUE_UNSUPPORTED_KERNEL
        NativeRootCopyId.SRCU_VALUE_REPEATABLE -> NativeRootCopyKey.SRCU_VALUE_REPEATABLE
        NativeRootCopyId.SRCU_VALUE_NOT_OBSERVED -> NativeRootCopyKey.SRCU_VALUE_NOT_OBSERVED
        NativeRootCopyId.SRCU_VALUE_INCONCLUSIVE -> NativeRootCopyKey.SRCU_VALUE_INCONCLUSIVE
        NativeRootCopyId.SRCU_VALUE_NOT_EVALUATED -> NativeRootCopyKey.SRCU_VALUE_NOT_EVALUATED
        NativeRootCopyId.SRCU_VALUE_TIMED_OUT -> NativeRootCopyKey.SRCU_VALUE_TIMED_OUT
        NativeRootCopyId.SRCU_VALUE_BUSY -> NativeRootCopyKey.SRCU_VALUE_BUSY
        NativeRootCopyId.SRCU_VALUE_PERMISSION_TREE -> NativeRootCopyKey.SRCU_VALUE_PERMISSION_TREE
        NativeRootCopyId.SRCU_VALUE_CLEANUP_FAILED -> NativeRootCopyKey.SRCU_VALUE_CLEANUP_FAILED
        NativeRootCopyId.SRCU_VALUE_TRIGGER_FAILED -> NativeRootCopyKey.SRCU_VALUE_TRIGGER_FAILED
        NativeRootCopyId.SRCU_VALUE_NATIVE_FAILED -> NativeRootCopyKey.SRCU_VALUE_NATIVE_FAILED
        NativeRootCopyId.SRCU_VALUE_IPC_FAILED -> NativeRootCopyKey.SRCU_VALUE_IPC_FAILED
        NativeRootCopyId.SRCU_DETAIL -> NativeRootCopyKey.SRCU_DETAIL
        NativeRootCopyId.SYSCALL_VALUE_ANOMALY -> NativeRootCopyKey.SYSCALL_VALUE_ANOMALY
        NativeRootCopyId.SYSCALL_VALUE_BELOW -> NativeRootCopyKey.SYSCALL_VALUE_BELOW
        NativeRootCopyId.SYSCALL_VALUE_INCONCLUSIVE -> NativeRootCopyKey.SYSCALL_VALUE_INCONCLUSIVE
        NativeRootCopyId.SYSCALL_VALUE_UNSUPPORTED -> NativeRootCopyKey.SYSCALL_VALUE_UNSUPPORTED
        NativeRootCopyId.SYSCALL_DETAIL -> NativeRootCopyKey.SYSCALL_DETAIL
        NativeRootCopyId.KSTIMING_VALUE_REPEATED -> NativeRootCopyKey.KSTIMING_VALUE_REPEATED
        NativeRootCopyId.KSTIMING_VALUE_NOT_OBSERVED -> NativeRootCopyKey.KSTIMING_VALUE_NOT_OBSERVED
        NativeRootCopyId.KSTIMING_VALUE_UNSUPPORTED -> NativeRootCopyKey.KSTIMING_VALUE_UNSUPPORTED
        NativeRootCopyId.KSTIMING_VALUE_NOT_RUN -> NativeRootCopyKey.KSTIMING_VALUE_NOT_RUN
        NativeRootCopyId.KSTIMING_VALUE_NONINTERACTIVE -> NativeRootCopyKey.KSTIMING_VALUE_NONINTERACTIVE
        NativeRootCopyId.KSTIMING_VALUE_CANCELLED -> NativeRootCopyKey.KSTIMING_VALUE_CANCELLED
        NativeRootCopyId.KSTIMING_VALUE_TIMEOUT -> NativeRootCopyKey.KSTIMING_VALUE_TIMEOUT
        NativeRootCopyId.KSTIMING_VALUE_WORKER_DIED -> NativeRootCopyKey.KSTIMING_VALUE_WORKER_DIED
        NativeRootCopyId.KSTIMING_VALUE_PREFLIGHT -> NativeRootCopyKey.KSTIMING_VALUE_PREFLIGHT
        NativeRootCopyId.KSTIMING_VALUE_PROTOCOL -> NativeRootCopyKey.KSTIMING_VALUE_PROTOCOL
        NativeRootCopyId.KSTIMING_VALUE_UNAVAILABLE -> NativeRootCopyKey.KSTIMING_VALUE_UNAVAILABLE
        NativeRootCopyId.KSTIMING_DETAIL -> NativeRootCopyKey.KSTIMING_DETAIL
        NativeRootCopyId.FINDING_KSU_SUPERCALL -> NativeRootCopyKey.FINDING_KSU_SUPERCALL
        NativeRootCopyId.FINDING_KSU_SAFE_MODE -> NativeRootCopyKey.FINDING_KSU_SAFE_MODE
        NativeRootCopyId.FINDING_KERNELPATCH_SUPERKEY_READ -> NativeRootCopyKey.FINDING_KERNELPATCH_SUPERKEY_READ
        NativeRootCopyId.FINDING_SYSTEM_CALL_FILTERED -> NativeRootCopyKey.FINDING_SYSTEM_CALL_FILTERED
        NativeRootCopyId.FINDING_SUPERCALL_TIMING_RATIO -> NativeRootCopyKey.FINDING_SUPERCALL_TIMING_RATIO
        NativeRootCopyId.FINDING_STATX_UNAVAILABLE -> NativeRootCopyKey.FINDING_STATX_UNAVAILABLE
        NativeRootCopyId.FINDING_STATX_OBSERVATION -> NativeRootCopyKey.FINDING_STATX_OBSERVATION
        NativeRootCopyId.FINDING_PROCFS_ATIME -> NativeRootCopyKey.FINDING_PROCFS_ATIME
        NativeRootCopyId.FINDING_SUSFS_SIDE_CHANNEL -> NativeRootCopyKey.FINDING_SUSFS_SIDE_CHANNEL
        NativeRootCopyId.FINDING_SETRESUID -> NativeRootCopyKey.FINDING_SETRESUID
        NativeRootCopyId.FINDING_KERNELSU_PRCTL -> NativeRootCopyKey.FINDING_KERNELSU_PRCTL
        NativeRootCopyId.FINDING_APP_PTY -> NativeRootCopyKey.FINDING_APP_PTY
        NativeRootCopyId.FINDING_NETLINK_MAC_LEAK -> NativeRootCopyKey.FINDING_NETLINK_MAC_LEAK
        NativeRootCopyId.FINDING_NETLINK_NEIGHBOR_LEAK -> NativeRootCopyKey.FINDING_NETLINK_NEIGHBOR_LEAK
        NativeRootCopyId.FINDING_RTM_ACCEPTED -> NativeRootCopyKey.FINDING_RTM_ACCEPTED
        NativeRootCopyId.FINDING_RTM_COVERAGE_LIMITED -> NativeRootCopyKey.FINDING_RTM_COVERAGE_LIMITED
        NativeRootCopyId.FINDING_APATCH_MINCORE -> NativeRootCopyKey.FINDING_APATCH_MINCORE
        NativeRootCopyId.FINDING_APATCH_TIMING -> NativeRootCopyKey.FINDING_APATCH_TIMING
        NativeRootCopyId.FINDING_CGROUP_UID_MISMATCH -> NativeRootCopyKey.FINDING_CGROUP_UID_MISMATCH
        NativeRootCopyId.FINDING_CGROUP_VISIBILITY -> NativeRootCopyKey.FINDING_CGROUP_VISIBILITY
        NativeRootCopyId.FINDING_MOUNT_ANCHOR_DRIFT -> NativeRootCopyKey.FINDING_MOUNT_ANCHOR_DRIFT
        NativeRootCopyId.FINDING_MOUNT_NAMESPACE_DRIFT -> NativeRootCopyKey.FINDING_MOUNT_NAMESPACE_DRIFT
        NativeRootCopyId.FINDING_KSU_MANAGER_MANIFEST -> NativeRootCopyKey.FINDING_KSU_MANAGER_MANIFEST
        NativeRootCopyId.FINDING_ROOT_MANAGER_PROCESS -> NativeRootCopyKey.FINDING_ROOT_MANAGER_PROCESS
        NativeRootCopyId.FINDING_UNEXPECTED_ROOT_PROCESS -> NativeRootCopyKey.FINDING_UNEXPECTED_ROOT_PROCESS
        NativeRootCopyId.FINDING_SHELL_TMP_OWNER -> NativeRootCopyKey.FINDING_SHELL_TMP_OWNER
        NativeRootCopyId.FINDING_SHELL_TMP_MODE -> NativeRootCopyKey.FINDING_SHELL_TMP_MODE
        NativeRootCopyId.FINDING_SHELL_TMP_INODE -> NativeRootCopyKey.FINDING_SHELL_TMP_INODE
        NativeRootCopyId.FINDING_TEMP_ROOT_ARTIFACT -> NativeRootCopyKey.FINDING_TEMP_ROOT_ARTIFACT
        NativeRootCopyId.FINDING_TEMP_ROOT_CVE_ARTIFACT -> NativeRootCopyKey.FINDING_TEMP_ROOT_CVE_ARTIFACT
        NativeRootCopyId.FINDING_LSPOSED_ROOT_CONTEXT -> NativeRootCopyKey.FINDING_LSPOSED_ROOT_CONTEXT
        NativeRootCopyId.METHOD_ROW_NR_SUPERCALL -> NativeRootCopyKey.METHOD_ROW_NR_SUPERCALL
        NativeRootCopyId.METHOD_ROW_SUPERKEY -> NativeRootCopyKey.METHOD_ROW_SUPERKEY
        NativeRootCopyId.METHOD_ROW_DEVPTS -> NativeRootCopyKey.METHOD_ROW_DEVPTS
        NativeRootCopyId.METHOD_ROW_PERMISSION_BOUNDARY -> NativeRootCopyKey.METHOD_ROW_PERMISSION_BOUNDARY
        NativeRootCopyId.METHOD_ROW_KERNEL_TRACES -> NativeRootCopyKey.METHOD_ROW_KERNEL_TRACES
        NativeRootCopyId.METHOD_ROW_PROPERTY_RESIDUE -> NativeRootCopyKey.METHOD_ROW_PROPERTY_RESIDUE
        NativeRootCopyId.METHOD_ROW_TEMP_ROOT -> NativeRootCopyKey.METHOD_ROW_TEMP_ROOT
        NativeRootCopyId.METHOD_ROW_NATIVE_LIBRARY -> NativeRootCopyKey.METHOD_ROW_NATIVE_LIBRARY
        NativeRootCopyId.METHOD_ROW_SIGNAL_SUMMARY -> NativeRootCopyKey.METHOD_ROW_SIGNAL_SUMMARY
        NativeRootCopyId.METHOD_ROW_KSU_TIMING -> NativeRootCopyKey.METHOD_ROW_KSU_TIMING
        NativeRootCopyId.METHOD_ROW_SYSCALL_TIMING -> NativeRootCopyKey.METHOD_ROW_SYSCALL_TIMING
        NativeRootCopyId.METHOD_ROW_WRAPPER_LEAK -> NativeRootCopyKey.METHOD_ROW_WRAPPER_LEAK
        NativeRootCopyId.ROW_SRCU_TIMING -> NativeRootCopyKey.ROW_SRCU_TIMING
        NativeRootCopyId.M_THRONE_HUNT_DETAIL_RAW -> NativeRootCopyKey.M_THRONE_HUNT_DETAIL_RAW
        NativeRootCopyId.SCAN_PROC_MOUNT_VIEWS -> NativeRootCopyKey.SCAN_PROC_MOUNT_VIEWS
        NativeRootCopyId.SCAN_PROC_VIEW_EXPECTED -> NativeRootCopyKey.SCAN_PROC_VIEW_EXPECTED
        NativeRootCopyId.SCAN_PROC_VIEW_PIDS -> NativeRootCopyKey.SCAN_PROC_VIEW_PIDS
        NativeRootCopyId.METHOD_ROW_SELF_UIDS -> NativeRootCopyKey.METHOD_ROW_SELF_UIDS
        NativeRootCopyId.METHOD_ROW_PRIVILEGED_IDENTITY -> NativeRootCopyKey.METHOD_ROW_PRIVILEGED_IDENTITY
        NativeRootCopyId.METHOD_ROW_SOCK_DIAG -> NativeRootCopyKey.METHOD_ROW_SOCK_DIAG
        NativeRootCopyId.METHOD_ROW_PAGE_PAIR -> NativeRootCopyKey.METHOD_ROW_PAGE_PAIR
}

internal fun DomainUiText.toCopyText(): CopyUiText = when (this) {
    is DomainUiText.Literal -> CopyUiText.Literal(value)
    is DomainUiText.Message -> CopyUiText.Message(key.toCopyKey(), args.map { it.toCopyArg() })
    is DomainUiText.Plural -> CopyUiText.Plural(key.toCopyKey(), count, args.map { it.toCopyArg() })
}

internal fun DomainArg.toCopyArg(): CopyArg = when (this) {
    is DomainArg.Literal -> CopyArg.Literal(value)
    is DomainArg.Count -> CopyArg.Count(value)
    is DomainArg.Nested -> CopyArg.Nested(text.toCopyText())
}
