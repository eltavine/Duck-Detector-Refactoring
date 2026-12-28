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

package com.eltavine.duckdetector.features.mount.data.repository

import com.eltavine.duckdetector.capability.earlypreload.data.EarlyMountPreloadResult
import com.eltavine.duckdetector.features.mount.data.native.MountNativeFinding
import com.eltavine.duckdetector.features.mount.data.native.MountNativeSnapshot
import com.eltavine.duckdetector.features.mount.data.probes.ShellTmpConcealmentProbeResult
import com.eltavine.duckdetector.features.mount.domain.MountAnonymousDeviceState
import com.eltavine.duckdetector.features.mount.domain.MountFinding
import com.eltavine.duckdetector.features.mount.domain.MountFindingDetailKind
import com.eltavine.duckdetector.features.mount.domain.MountFindingGroup
import com.eltavine.duckdetector.features.mount.domain.MountFindingKind
import com.eltavine.duckdetector.features.mount.domain.MountFindingSeverity
import com.eltavine.duckdetector.features.mount.domain.MountFindingValueKind
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextExposure
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextNamespaceAssessment
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextReport

internal fun MountRepository.buildFindings(
    snapshot: MountNativeSnapshot,
    preloadResult: EarlyMountPreloadResult,
    shellTmpResult: ShellTmpConcealmentProbeResult,
    zygoteNext: MountZygoteNextReport,
): List<MountFinding> {
    val mapped = snapshot.findings.mapIndexed { index, finding ->
        val kind = finding.kind?.let(MountFindingKind::fromToken)
        MountFinding(
            id = "native_$index",
            label = finding.label,
            value = finding.value,
            group = finding.group.toGroup(),
            severity = finding.severity.toSeverity(),
            detail = finding.detail.takeIf { it.isNotBlank() },
            detailMonospace = shouldRenderMonospace(finding),
            kind = kind,
            valueKind = nativeValueKind(kind),
            detailKind = nativeDetailKind(kind),
            copyArgs = nativeCopyArgs(kind, finding.value),
            copyDetail = finding.copyDetail?.takeIf { finding.detail.isNotBlank() },
        )
    }

    val informational = buildList {
        add(
            MountFinding(
                id = "anonymous_device_minors",
                label = "Anonymous device minors",
                value = snapshot.anonymousDeviceState.summary,
                group = MountFindingGroup.CONSISTENCY,
                severity = MountFindingSeverity.INFO,
                detail = snapshot.anonymousDeviceDetail.ifBlank {
                    "Anonymous-device diagnostic detail was not collected."
                },
                detailMonospace = true,
                kind = if (snapshot.anonymousDeviceDetail.isBlank() || snapshot.anonymousDeviceDetailOmitted) {
                    MountFindingKind.ANONYMOUS_DEVICE_MINORS_FALLBACK
                } else {
                    MountFindingKind.ANONYMOUS_DEVICE_MINORS
                },
                anonymousDeviceState = snapshot.anonymousDeviceState,
                valueKind = anonymousValueKind(snapshot.anonymousDeviceState),
                detailKind = if (snapshot.anonymousDeviceDetail.isBlank() || snapshot.anonymousDeviceDetailOmitted) {
                    MountFindingDetailKind.ANONYMOUS_DEVICE_FALLBACK
                } else {
                    null
                },
                copyDetail = snapshot.anonymousDeviceDetailCopy?.takeIf {
                    snapshot.anonymousDeviceDetail.isNotBlank() && !snapshot.anonymousDeviceDetailOmitted
                },
            ),
        )
        if (!snapshot.initNamespaceReadable) {
            add(
                MountFinding(
                    id = "init_namespace_scope",
                    label = "Init namespace access",
                    value = "Restricted",
                    group = MountFindingGroup.CONSISTENCY,
                    severity = MountFindingSeverity.INFO,
                    detail = "Reading /proc/1/ns/mnt is normally blocked for unprivileged apps, so namespace comparison coverage is partial.",
                    kind = MountFindingKind.INIT_NAMESPACE_ACCESS,
                    valueKind = MountFindingValueKind.RESTRICTED,
                    detailKind = MountFindingDetailKind.INIT_NAMESPACE_SCOPE,
                ),
            )
        }
        if (snapshot.permissionTotal > 0 && snapshot.permissionDenied > 0) {
            add(
                MountFinding(
                    id = "permission_coverage",
                    label = "Path coverage",
                    value = "${coveragePercent(snapshot)}%",
                    group = MountFindingGroup.CONSISTENCY,
                    severity = MountFindingSeverity.INFO,
                    detail = "Accessible checks: ${snapshot.permissionAccessible}/${snapshot.permissionTotal}. Permission-denied checks: ${snapshot.permissionDenied}. Restricted visibility is not evidence of root.",
                    kind = MountFindingKind.PERMISSION_COVERAGE,
                    copyArgs = listOf(
                        snapshot.permissionAccessible.toString(),
                        snapshot.permissionTotal.toString(),
                        snapshot.permissionDenied.toString(),
                    ),
                    detailKind = MountFindingDetailKind.PERMISSION_COVERAGE,
                ),
            )
        }
        if (snapshot.overlayfsKernelSupport &&
            mapped.none { it.kind == MountFindingKind.OVERLAYFS_KERNEL_SUPPORT }
        ) {
            add(
                MountFinding(
                    id = "overlayfs_support",
                    label = "Overlayfs kernel support",
                    value = "Present",
                    group = MountFindingGroup.FILESYSTEM,
                    severity = MountFindingSeverity.INFO,
                    detail = "Kernel overlayfs support exists. This only matters when combined with suspicious mount behavior.",
                    kind = MountFindingKind.OVERLAYFS_KERNEL_SUPPORT,
                    valueKind = MountFindingValueKind.PRESENT,
                    detailKind = MountFindingDetailKind.OVERLAYFS_KERNEL_SUPPORT,
                ),
            )
        }
    }

    val runtimeAndInformational = mapped + informational + buildZygoteNextFindings(zygoteNext)
    val withShellTmp = runtimeAndInformational + shellTmpResult.findings
    val preloadFindings = buildPreloadFindings(preloadResult)
    val merged = mergePreloadFindings(
        baseFindings = withShellTmp,
        preloadFindings = preloadFindings,
    )

    return merged.sortedWith(
        compareBy<MountFinding> { severityPriority(it.severity) }
            .thenBy { groupPriority(it.group) }
            .thenBy { it.label },
    )
}

internal fun MountRepository.buildZygoteNextFindings(
    zygoteNext: MountZygoteNextReport,
): List<MountFinding> {
    return buildList {
        if (zygoteNext.namespaceAssessment == MountZygoteNextNamespaceAssessment.PRIVATE_ANOMALY ||
            zygoteNext.namespaceAssessment == MountZygoteNextNamespaceAssessment.INCONSISTENT
        ) {
            add(
                MountFinding(
                    id = "zygote_next_namespace_anomaly",
                    label = "Zygote next namespace observation",
                    value = "Coverage unverified",
                    group = MountFindingGroup.CONSISTENCY,
                    severity = MountFindingSeverity.INFO,
                    detail = zygoteNext.namespaceAssessmentDetail,
                    kind = MountFindingKind.ZYGOTE_NAMESPACE_OBSERVATION,
                    namespaceCoverageReasons = zygoteNext.namespaceCoverageReasons,
                    valueKind = MountFindingValueKind.COVERAGE_UNVERIFIED,
                    detailKind = MountFindingDetailKind.ZYGOTE_NAMESPACE_ASSESSMENT,
                    namespaceAssessment = zygoteNext.namespaceAssessment,
                ),
            )
        }
        if (zygoteNext.exposure == MountZygoteNextExposure.ROOT_MOUNT_EXPOSURE) {
            add(
                MountFinding(
                    id = "zygote_next_root_mount_exposure",
                    label = "Root mount exposure",
                    value = "ROOT_MOUNT_EXPOSURE",
                    group = MountFindingGroup.RUNTIME,
                    severity = MountFindingSeverity.DANGER,
                    detail = zygoteNext.dangerousMarkers.joinToString("\n") { marker ->
                        "${marker.labels.joinToString("+")}: ${marker.mountPoint} " +
                            "[${marker.fileSystemType}; root=${marker.mountRoot}; source=${marker.source}]"
                    },
                    detailMonospace = true,
                    kind = MountFindingKind.ZYGOTE_ROOT_MOUNT_EXPOSURE,
                ),
            )
        }
    }
}

internal fun MountRepository.shouldRenderMonospace(finding: MountNativeFinding): Boolean {
    return finding.detail.contains("/proc/") ||
            finding.detail.contains("/system/") ||
            finding.detail.contains("/data/adb") ||
            finding.detail.contains("0x")
}

internal fun String.toGroup(): MountFindingGroup {
    return when (uppercase()) {
        "ARTIFACTS" -> MountFindingGroup.ARTIFACTS
        "RUNTIME" -> MountFindingGroup.RUNTIME
        "FILESYSTEM" -> MountFindingGroup.FILESYSTEM
        "CONSISTENCY" -> MountFindingGroup.CONSISTENCY
        else -> MountFindingGroup.CONSISTENCY
    }
}

internal fun String.toSeverity(): MountFindingSeverity {
    return when (uppercase()) {
        "DANGER" -> MountFindingSeverity.DANGER
        "WARNING" -> MountFindingSeverity.WARNING
        "SAFE" -> MountFindingSeverity.SAFE
        else -> MountFindingSeverity.INFO
    }
}

internal fun MountRepository.severityPriority(severity: MountFindingSeverity): Int {
    return when (severity) {
        MountFindingSeverity.DANGER -> 0
        MountFindingSeverity.WARNING -> 1
        MountFindingSeverity.INFO -> 2
        MountFindingSeverity.SAFE -> 3
    }
}

internal fun MountRepository.groupPriority(group: MountFindingGroup): Int {
    return when (group) {
        MountFindingGroup.ARTIFACTS -> 0
        MountFindingGroup.RUNTIME -> 1
        MountFindingGroup.FILESYSTEM -> 2
        MountFindingGroup.CONSISTENCY -> 3
    }
}

internal fun MountRepository.coveragePercent(snapshot: MountNativeSnapshot): Int {
    return if (snapshot.permissionTotal <= 0) {
        100
    } else {
        ((snapshot.permissionAccessible.toDouble() / snapshot.permissionTotal.toDouble()) * 100.0).toInt()
    }
}

private fun anonymousValueKind(state: MountAnonymousDeviceState): MountFindingValueKind {
    return when (state) {
        MountAnonymousDeviceState.NOT_COLLECTED,
        MountAnonymousDeviceState.UNAVAILABLE,
        -> MountFindingValueKind.UNAVAILABLE
        MountAnonymousDeviceState.UNSUPPORTED -> MountFindingValueKind.UNSUPPORTED
        MountAnonymousDeviceState.INCONCLUSIVE -> MountFindingValueKind.INCONCLUSIVE
        MountAnonymousDeviceState.PARTIAL -> MountFindingValueKind.PARTIAL
        MountAnonymousDeviceState.OBSERVED -> MountFindingValueKind.GAPS_OBSERVED
        MountAnonymousDeviceState.NO_GAPS -> MountFindingValueKind.NO_GAPS_OBSERVED
    }
}

internal fun nativeValueKind(kind: MountFindingKind?): MountFindingValueKind? = when (kind) {
    MountFindingKind.BUSYBOX_BINARY,
    MountFindingKind.MAGISK_DATA_DIRECTORY,
    MountFindingKind.MAGISK_DATABASE,
    MountFindingKind.KERNELSU_DATA_DIRECTORY,
    MountFindingKind.KERNELSU_DAEMON,
    MountFindingKind.APATCH_DATA_DIRECTORY,
    MountFindingKind.APATCH_DAEMON,
    MountFindingKind.ROOT_MODULES_DIRECTORY,
    MountFindingKind.ROOT_SERVICE_SCRIPTS,
    MountFindingKind.POST_FS_DATA_SCRIPTS,
    MountFindingKind.ADB_DEBUG_PROP,
    MountFindingKind.USERDEBUG_SEPOLICY,
    MountFindingKind.FORCE_DEBUGGABLE,
    MountFindingKind.FORCE_ADB,
    MountFindingKind.META_HYBRID_DEVICE,
    MountFindingKind.META_HYBRID_PATCH_PATH,
    MountFindingKind.MAGIC_MOUNT_WORKDIR,
    MountFindingKind.ROOT_CORE_MODULES,
    -> MountFindingValueKind.PRESENT
    MountFindingKind.ZYGISK_LIBRARY,
    MountFindingKind.RIRU_LIBRARY,
    MountFindingKind.RIRU_MODULE_LIBRARY,
    MountFindingKind.MAGISK_HIDDEN_MEMORY_PATH,
    MountFindingKind.MAGISK_SBIN_MEMORY_PATH,
    -> MountFindingValueKind.MAPPED
    MountFindingKind.DATA_ADB_ACCESS -> MountFindingValueKind.RESTRICTED
    MountFindingKind.NAMESPACE_DIFFERENT -> MountFindingValueKind.DIFFERENT_FROM_INIT
    MountFindingKind.NAMESPACE_MATCHES -> MountFindingValueKind.MATCHES_INIT
    MountFindingKind.MOUNT_CONSISTENCY_READLINK,
    MountFindingKind.MOUNT_CONSISTENCY_COMPARE,
    MountFindingKind.MOUNT_ID_COVERAGE_UNAVAILABLE,
    -> MountFindingValueKind.UNAVAILABLE
    MountFindingKind.MOUNT_CONSISTENCY_MISMATCH -> MountFindingValueKind.FILESYSTEM_MISMATCH
    MountFindingKind.MOUNT_CONSISTENCY_PARTIAL -> MountFindingValueKind.PARTIAL_COVERAGE
    MountFindingKind.MOUNT_CONSISTENCY_OVERLAY -> MountFindingValueKind.OVERLAY_VIEW_OBSERVATION
    MountFindingKind.ROOT_MOUNT_PROPAGATION_PRIVATE,
    MountFindingKind.ROOT_MOUNT_PROPAGATION_MARKERS,
    -> MountFindingValueKind.PRIVATE
    MountFindingKind.MOUNT_ID_OBSERVED -> MountFindingValueKind.OBSERVED
    MountFindingKind.NATIVE_PEER_GROUP_GAP ->
        MountFindingValueKind.MISSING_MASTER_IDS_EXCEED_ALLOWANCE
    MountFindingKind.MOUNT_ID_ORIGINAL_BIT -> MountFindingValueKind.NATIVETEST_ORIGINAL_BIT
    MountFindingKind.STATX_DATA_MOUNT_ID -> MountFindingValueKind.LITERAL_MOUNT_ID_DIFFERS
    MountFindingKind.DEBUG_RAMDISK_DEVICE -> MountFindingValueKind.OBSERVATION
    else -> null
}

internal fun nativeDetailKind(kind: MountFindingKind?): MountFindingDetailKind? = when (kind) {
    MountFindingKind.DATA_ADB_ACCESS -> MountFindingDetailKind.DATA_ADB_ACCESS
    MountFindingKind.NAMESPACE_MATCHES -> MountFindingDetailKind.NAMESPACE_MATCHES
    MountFindingKind.MOUNT_CONSISTENCY_READLINK -> MountFindingDetailKind.MOUNT_CONSISTENCY_READLINK
    MountFindingKind.MOUNT_CONSISTENCY_COMPARE -> MountFindingDetailKind.MOUNT_CONSISTENCY_COMPARE
    MountFindingKind.MOUNT_CONSISTENCY_PARTIAL -> MountFindingDetailKind.MOUNT_CONSISTENCY_PARTIAL
    MountFindingKind.MOUNT_CONSISTENCY_OVERLAY -> MountFindingDetailKind.MOUNT_CONSISTENCY_OVERLAY
    MountFindingKind.ROOT_MOUNT_PROPAGATION_PRIVATE ->
        MountFindingDetailKind.ROOT_MOUNT_PROPAGATION_PRIVATE
    MountFindingKind.MOUNT_ID_COVERAGE_UNAVAILABLE ->
        MountFindingDetailKind.MOUNT_ID_COVERAGE_UNAVAILABLE
    MountFindingKind.DEBUG_RAMDISK_DEVICE -> MountFindingDetailKind.DEBUG_RAMDISK_DEVICE
    MountFindingKind.SYSTEM_FILESYSTEM_OVERLAY -> MountFindingDetailKind.SYSTEM_FILESYSTEM_OVERLAY
    MountFindingKind.SYSTEM_TMPFS -> MountFindingDetailKind.SYSTEM_TMPFS
    MountFindingKind.STATX_MOUNT_ROOT -> MountFindingDetailKind.STATX_MOUNT_ROOT
    else -> null
}

internal fun nativeCopyArgs(kind: MountFindingKind?, value: String): List<String> = when (kind) {
    MountFindingKind.SYSTEM_FILESYSTEM_OVERLAY,
    MountFindingKind.SYSTEM_TMPFS,
    MountFindingKind.STATX_MOUNT_ROOT,
    -> listOf(value)
    else -> emptyList()
}
