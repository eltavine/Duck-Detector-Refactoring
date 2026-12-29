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

package com.eltavine.duckdetector.features.nativeroot.data.repository

import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFinding
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCoverage
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingKind
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootLegacyPtyOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootPermissionBoundaryOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.UiText

/**
 * Derives presentation descriptors from producer-supplied typed kinds and outcomes.
 * Canonical label/value/detail stay untouched for reports and diagnostics.
 */
internal fun NativeRootFinding.withTypedSemantics(): NativeRootFinding {
    val typedCoverage = when (kind) {
        NativeRootFindingKind.STATX_UNAVAILABLE, NativeRootFindingKind.PROCFS_ATIME -> coverage
        NativeRootFindingKind.RTM_COVERAGE_LIMITED -> NativeRootFindingCoverage.COVERAGE_LIMITED
        NativeRootFindingKind.APATCH_MINCORE, NativeRootFindingKind.APATCH_TIMING -> coverage
        NativeRootFindingKind.APP_PTY -> when (legacyPtyOutcome) {
            NativeRootLegacyPtyOutcome.UNAVAILABLE -> NativeRootFindingCoverage.UNAVAILABLE
            else -> NativeRootFindingCoverage.NONE
        }
        else -> NativeRootFindingCoverage.NONE
    }
    val typedPermission = when (kind) {
        NativeRootFindingKind.RTM_ACCEPTED -> NativeRootPermissionBoundaryOutcome.ACCEPTED
        NativeRootFindingKind.RTM_COVERAGE_LIMITED -> NativeRootPermissionBoundaryOutcome.COVERAGE_LIMITED
        else -> NativeRootPermissionBoundaryOutcome.NONE
    }
    val labelKey = kind.toCopyId()
    val typedValue = when (kind) {
        NativeRootFindingKind.APP_PTY -> when (legacyPtyOutcome) {
            NativeRootLegacyPtyOutcome.DETECTED -> DomainCopyText.Message(NativeRootCopyId.VALUE_DETECTED)
            else -> DomainCopyText.Message(NativeRootCopyId.VALUE_UNAVAILABLE)
        }
        else -> null
    }
    val existing = copy
    val typedCopy = when {
        existing != null -> existing.copy(value = existing.value ?: typedValue)
        labelKey != null -> NativeRootFindingCopy(label = DomainCopyText.Message(labelKey), value = typedValue)
        else -> null
    }
    return copy(
        coverage = typedCoverage,
        permissionBoundaryOutcome = typedPermission,
        copy = typedCopy,
    )
}

private fun NativeRootFindingKind.toCopyId(): NativeRootCopyId? = when (this) {
    NativeRootFindingKind.RAW -> null
    NativeRootFindingKind.KSU_SUPERCALL -> NativeRootCopyId.FINDING_KSU_SUPERCALL
    NativeRootFindingKind.KSU_SAFE_MODE -> NativeRootCopyId.FINDING_KSU_SAFE_MODE
    NativeRootFindingKind.KERNELPATCH_SUPERKEY_READ -> NativeRootCopyId.FINDING_KERNELPATCH_SUPERKEY_READ
    NativeRootFindingKind.SYSTEM_CALL_FILTERED -> NativeRootCopyId.FINDING_SYSTEM_CALL_FILTERED
    NativeRootFindingKind.SUPERCALL_TIMING_RATIO -> NativeRootCopyId.FINDING_SUPERCALL_TIMING_RATIO
    NativeRootFindingKind.STATX_UNAVAILABLE -> NativeRootCopyId.FINDING_STATX_UNAVAILABLE
    NativeRootFindingKind.STATX_OBSERVATION -> NativeRootCopyId.FINDING_STATX_OBSERVATION
    NativeRootFindingKind.PROCFS_ATIME -> NativeRootCopyId.FINDING_PROCFS_ATIME
    NativeRootFindingKind.SUSFS_SIDE_CHANNEL -> NativeRootCopyId.FINDING_SUSFS_SIDE_CHANNEL
    NativeRootFindingKind.SETRESUID -> NativeRootCopyId.FINDING_SETRESUID
    NativeRootFindingKind.KERNELSU_PRCTL -> NativeRootCopyId.FINDING_KERNELSU_PRCTL
    NativeRootFindingKind.APP_PTY -> NativeRootCopyId.FINDING_APP_PTY
    NativeRootFindingKind.NETLINK_MAC_LEAK -> NativeRootCopyId.FINDING_NETLINK_MAC_LEAK
    NativeRootFindingKind.NETLINK_NEIGHBOR_LEAK -> NativeRootCopyId.FINDING_NETLINK_NEIGHBOR_LEAK
    NativeRootFindingKind.RTM_ACCEPTED -> NativeRootCopyId.FINDING_RTM_ACCEPTED
    NativeRootFindingKind.RTM_COVERAGE_LIMITED -> NativeRootCopyId.FINDING_RTM_COVERAGE_LIMITED
    NativeRootFindingKind.APATCH_MINCORE -> NativeRootCopyId.FINDING_APATCH_MINCORE
    NativeRootFindingKind.APATCH_TIMING -> NativeRootCopyId.FINDING_APATCH_TIMING
    NativeRootFindingKind.CGROUP_UID_MISMATCH -> NativeRootCopyId.FINDING_CGROUP_UID_MISMATCH
    NativeRootFindingKind.CGROUP_VISIBILITY -> NativeRootCopyId.FINDING_CGROUP_VISIBILITY
    NativeRootFindingKind.MOUNT_ANCHOR_DRIFT -> NativeRootCopyId.FINDING_MOUNT_ANCHOR_DRIFT
    NativeRootFindingKind.MOUNT_NAMESPACE_DRIFT -> NativeRootCopyId.FINDING_MOUNT_NAMESPACE_DRIFT
    NativeRootFindingKind.KSU_MANAGER_MANIFEST -> NativeRootCopyId.FINDING_KSU_MANAGER_MANIFEST
    NativeRootFindingKind.ROOT_MANAGER_PROCESS -> NativeRootCopyId.FINDING_ROOT_MANAGER_PROCESS
    NativeRootFindingKind.UNEXPECTED_ROOT_PROCESS -> NativeRootCopyId.FINDING_UNEXPECTED_ROOT_PROCESS
    NativeRootFindingKind.SHELL_TMP_OWNER -> NativeRootCopyId.FINDING_SHELL_TMP_OWNER
    NativeRootFindingKind.SHELL_TMP_MODE -> NativeRootCopyId.FINDING_SHELL_TMP_MODE
    NativeRootFindingKind.SHELL_TMP_INODE -> NativeRootCopyId.FINDING_SHELL_TMP_INODE
    NativeRootFindingKind.TEMP_ROOT_ARTIFACT -> NativeRootCopyId.FINDING_TEMP_ROOT_ARTIFACT
    NativeRootFindingKind.TEMP_ROOT_CVE_ARTIFACT -> NativeRootCopyId.FINDING_TEMP_ROOT_CVE_ARTIFACT
    NativeRootFindingKind.LSPOSED_ROOT_CONTEXT -> NativeRootCopyId.FINDING_LSPOSED_ROOT_CONTEXT
}
