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
import com.eltavine.duckdetector.features.mount.data.native.MountNativeSnapshot
import com.eltavine.duckdetector.features.mount.data.probes.ShellTmpConcealmentProbeResult
import com.eltavine.duckdetector.features.mount.domain.MountAnonymousDeviceState
import com.eltavine.duckdetector.features.mount.domain.MountFinding
import com.eltavine.duckdetector.features.mount.domain.MountFindingGroup
import com.eltavine.duckdetector.features.mount.domain.MountFindingKind
import com.eltavine.duckdetector.features.mount.domain.MountFindingOrigin
import com.eltavine.duckdetector.features.mount.domain.MountFindingSeverity
import com.eltavine.duckdetector.features.mount.domain.MountMethodDetailKind
import com.eltavine.duckdetector.features.mount.domain.MountMethodKind
import com.eltavine.duckdetector.features.mount.domain.MountMethodOutcome
import com.eltavine.duckdetector.features.mount.domain.MountMethodResult
import com.eltavine.duckdetector.features.mount.domain.MountMethodSummaryKind
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextExposure
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextNamespaceAssessment
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextReport
import com.eltavine.duckdetector.features.mount.domain.MountZygoteNextState

internal fun buildMethods(
    snapshot: MountNativeSnapshot,
    preloadResult: EarlyMountPreloadResult,
    shellTmpResult: ShellTmpConcealmentProbeResult,
    zygoteNext: MountZygoteNextReport,
    findings: List<MountFinding>,
): List<MountMethodResult> {
    val pathDanger = if (snapshot.dataAdbDetected) 1 else 0
    val mountsDanger = listOf(snapshot.magiskMountDetected, snapshot.ksuOverlayDetected, snapshot.rootMountArtifactDetected).count { it }
    val mountsWarning = listOf(snapshot.systemRwDetected, snapshot.overlayMountDetected, snapshot.loopDeviceDetected).count { it }
    val infoDanger = findings.count {
        it.origin != MountFindingOrigin.STARTUP_PRELOAD &&
            it.group == MountFindingGroup.CONSISTENCY && it.severity == MountFindingSeverity.DANGER
    }
    val pathObserved = snapshot.findings.any { it.group == "ARTIFACTS" && it.severity == "INFO" }
    val infoObserved = snapshot.findings.any { it.group == "CONSISTENCY" && it.severity == "INFO" } || listOf(
        snapshot.inconsistentMountDetected, snapshot.statxMntIdMismatch, snapshot.bindMountDetected,
        snapshot.mountOptionsAnomaly, snapshot.mountIdLoopholeDetected,
        snapshot.mountPropagationAnomaly, snapshot.namespaceAnomalyDetected,
    ).any { it }
    val fsWarning = listOf(
        snapshot.systemFsTypeAnomaly,
        snapshot.tmpfsSizeAnomaly,
        snapshot.suspiciousTmpfsDetected,
    ).count { it }
    val literalMountIdMismatch = findings.any {
        it.kind == MountFindingKind.STATX_MOUNT_ID_DIFFERS && it.severity == MountFindingSeverity.DANGER
    }

    return listOf(
        MountMethodResult(
            label = "Startup preload",
            summary = when {
                !preloadResult.available -> "Unavailable"
                preloadResult.hasDangerSignal -> "${preloadResult.findingCount} hit(s)"
                preloadResult.hasWarningSignal -> "${preloadResult.findingCount} signal(s)"
                preloadResult.findingCount > 0 -> "Observation"
                preloadResult.historicalMountCoverageLimited -> "Partial coverage"
                else -> "Clean"
            },
            outcome = when {
                !preloadResult.available -> MountMethodOutcome.SUPPORT
                preloadResult.hasDangerSignal -> MountMethodOutcome.DANGER
                preloadResult.hasWarningSignal -> MountMethodOutcome.WARNING
                preloadResult.findingCount > 0 || preloadResult.historicalMountCoverageLimited -> MountMethodOutcome.SUPPORT
                else -> MountMethodOutcome.CLEAN
            },
            detail = "Transparent NativeActivity launcher runs early namespace and mount checks before MainActivity starts.",
            kind = MountMethodKind.STARTUP_PRELOAD,
            summaryKind = when {
                !preloadResult.available -> MountMethodSummaryKind.UNAVAILABLE
                preloadResult.hasDangerSignal -> MountMethodSummaryKind.HITS
                preloadResult.hasWarningSignal -> MountMethodSummaryKind.SIGNALS
                preloadResult.findingCount > 0 -> MountMethodSummaryKind.OBSERVATION
                preloadResult.historicalMountCoverageLimited -> MountMethodSummaryKind.PARTIAL_COVERAGE
                else -> MountMethodSummaryKind.CLEAN
            },
            summaryCount = preloadResult.findingCount.takeIf {
                preloadResult.hasDangerSignal || preloadResult.hasWarningSignal
            },
            detailKind = MountMethodDetailKind.FIXED,
        ),
        buildZygoteNextMethod(zygoteNext),
        MountMethodResult(
            label = "Anonymous device minors",
            summary = snapshot.anonymousDeviceState.summary,
            outcome = if (snapshot.anonymousDeviceState == MountAnonymousDeviceState.NO_GAPS) {
                MountMethodOutcome.CLEAN
            } else {
                MountMethodOutcome.SUPPORT
            },
            detail = snapshot.anonymousDeviceDetail.ifBlank {
                "Anonymous-device observations were not collected by the native layer."
            },
            kind = MountMethodKind.ANONYMOUS_DEVICE,
            summaryKind = when (snapshot.anonymousDeviceState) {
                MountAnonymousDeviceState.NOT_COLLECTED,
                MountAnonymousDeviceState.UNAVAILABLE -> MountMethodSummaryKind.UNAVAILABLE
                MountAnonymousDeviceState.UNSUPPORTED -> MountMethodSummaryKind.UNSUPPORTED
                MountAnonymousDeviceState.INCONCLUSIVE -> MountMethodSummaryKind.INCONCLUSIVE
                MountAnonymousDeviceState.PARTIAL -> MountMethodSummaryKind.PARTIAL
                MountAnonymousDeviceState.OBSERVED -> MountMethodSummaryKind.GAPS_OBSERVED
                MountAnonymousDeviceState.NO_GAPS -> MountMethodSummaryKind.NO_GAPS_OBSERVED
            },
            detailKind = if (snapshot.anonymousDeviceDetailOmitted) {
                MountMethodDetailKind.ANONYMOUS_FALLBACK
            } else {
                MountMethodDetailKind.RAW
            },
            copyDetail = snapshot.anonymousDeviceDetailCopy?.takeIf {
                snapshot.anonymousDeviceDetail.isNotBlank() && !snapshot.anonymousDeviceDetailOmitted
            },
        ),
        MountMethodResult(
            label = "Path probes",
            summary = when {
                pathDanger > 0 -> "$pathDanger hit(s)"
                pathObserved || snapshot.busyboxDetected || snapshot.debugRamdiskDetected || snapshot.hybridMountDetected || snapshot.metaHybridMountDetected -> "Observation"
                snapshot.permissionDenied > 0 -> "Partial"
                snapshot.permissionTotal > 0 -> "Clean"
                else -> "Partial"
            },
            outcome = when {
                pathDanger > 0 -> MountMethodOutcome.DANGER
                pathObserved || snapshot.busyboxDetected || snapshot.debugRamdiskDetected || snapshot.hybridMountDetected || snapshot.metaHybridMountDetected -> MountMethodOutcome.SUPPORT
                snapshot.permissionDenied > 0 -> MountMethodOutcome.SUPPORT
                snapshot.permissionTotal > 0 -> MountMethodOutcome.CLEAN
                else -> MountMethodOutcome.SUPPORT
            },
            detail = "Busybox, /data/adb, debug ramdisk payload markers, and hybrid framework path checks.",
            kind = MountMethodKind.PATH_PROBES,
            summaryKind = when {
                pathDanger > 0 -> MountMethodSummaryKind.HITS
                pathObserved || snapshot.busyboxDetected || snapshot.debugRamdiskDetected || snapshot.hybridMountDetected || snapshot.metaHybridMountDetected -> MountMethodSummaryKind.OBSERVATION
                snapshot.permissionDenied > 0 || snapshot.permissionTotal <= 0 -> MountMethodSummaryKind.PARTIAL
                else -> MountMethodSummaryKind.CLEAN
            },
            summaryCount = pathDanger.takeIf { it > 0 },
            detailKind = MountMethodDetailKind.FIXED,
        ),
        MountMethodResult(
            label = "Shell tmp view",
            summary = when {
                !shellTmpResult.available -> "Unavailable"
                shellTmpResult.hasDanger -> "${shellTmpResult.findings.size} hit(s)"
                shellTmpResult.hasWarning -> "${shellTmpResult.findings.size} signal(s)"
                shellTmpResult.findings.isNotEmpty() -> "Observation"
                else -> "Clean"
            },
            outcome = when {
                !shellTmpResult.available -> MountMethodOutcome.SUPPORT
                shellTmpResult.hasDanger -> MountMethodOutcome.DANGER
                shellTmpResult.hasWarning -> MountMethodOutcome.WARNING
                shellTmpResult.findings.isNotEmpty() -> MountMethodOutcome.SUPPORT
                else -> MountMethodOutcome.CLEAN
            },
            detail = "Checks whether /data/local/tmp is selectively hidden or remapped compared with its parent and with /proc/self/mountinfo. ${shellTmpResult.detail}",
            kind = MountMethodKind.SHELL_TMP,
            summaryKind = when {
                !shellTmpResult.available -> MountMethodSummaryKind.UNAVAILABLE
                shellTmpResult.hasDanger -> MountMethodSummaryKind.HITS
                shellTmpResult.hasWarning -> MountMethodSummaryKind.SIGNALS
                shellTmpResult.findings.isNotEmpty() -> MountMethodSummaryKind.OBSERVATION
                else -> MountMethodSummaryKind.CLEAN
            },
            summaryCount = shellTmpResult.findings.size.takeIf {
                shellTmpResult.hasDanger || shellTmpResult.hasWarning
            },
            detailKind = MountMethodDetailKind.SHELL_TMP,
            copyArgs = listOf(shellTmpResult.detail),
        ),
        MountMethodResult(
            label = "/proc/self/mounts",
            summary = when {
                !snapshot.mountsReadable -> "Unavailable"
                mountsDanger > 0 -> "$mountsDanger hit(s)"
                mountsWarning > 0 -> "$mountsWarning review item(s)"
                snapshot.dmVerityBypassDetected || snapshot.findings.any { it.group == "RUNTIME" && it.severity == "INFO" } -> "Source observed"
                else -> "Clean"
            },
            outcome = when {
                !snapshot.mountsReadable -> MountMethodOutcome.SUPPORT
                mountsDanger > 0 -> MountMethodOutcome.DANGER
                mountsWarning > 0 -> MountMethodOutcome.WARNING
                snapshot.dmVerityBypassDetected || snapshot.findings.any { it.group == "RUNTIME" && it.severity == "INFO" } -> MountMethodOutcome.SUPPORT
                else -> MountMethodOutcome.CLEAN
            },
            detail = "Runtime mount table scan for Magisk paths, writable system partitions, overlays, loop devices, and observed source paths.",
            kind = MountMethodKind.PROC_MOUNTS,
            summaryKind = when {
                !snapshot.mountsReadable -> MountMethodSummaryKind.UNAVAILABLE
                mountsDanger > 0 -> MountMethodSummaryKind.HITS
                mountsWarning > 0 -> MountMethodSummaryKind.REVIEW_ITEMS
                snapshot.dmVerityBypassDetected || snapshot.findings.any { it.group == "RUNTIME" && it.severity == "INFO" } -> MountMethodSummaryKind.SOURCE_OBSERVED
                else -> MountMethodSummaryKind.CLEAN
            },
            summaryCount = when {
                mountsDanger > 0 -> mountsDanger
                mountsWarning > 0 -> mountsWarning
                else -> null
            },
            detailKind = MountMethodDetailKind.FIXED,
        ),
        MountMethodResult(
            label = "/proc/self/maps",
            summary = when {
                !snapshot.mapsReadable -> "Unavailable"
                snapshot.zygiskCacheDetected -> "Zygisk/Riru"
                else -> "Clean"
            },
            outcome = when {
                !snapshot.mapsReadable -> MountMethodOutcome.SUPPORT
                snapshot.zygiskCacheDetected -> MountMethodOutcome.DANGER
                else -> MountMethodOutcome.CLEAN
            },
            detail = "Memory-map scan for Zygisk, Riru, and Magisk-hidden library paths.",
            kind = MountMethodKind.PROC_MAPS,
            summaryKind = when {
                !snapshot.mapsReadable -> MountMethodSummaryKind.UNAVAILABLE
                snapshot.zygiskCacheDetected -> MountMethodSummaryKind.ZYGISK_RIRU
                else -> MountMethodSummaryKind.CLEAN
            },
            detailKind = MountMethodDetailKind.FIXED,
        ),
        MountMethodResult(
            label = "/proc/self/mountinfo",
            summary = when {
                !snapshot.mountInfoReadable -> "Unavailable"
                infoDanger > 0 -> "$infoDanger hit(s)"
                infoObserved -> "Observation"
                else -> "Clean"
            },
            outcome = when {
                !snapshot.mountInfoReadable -> MountMethodOutcome.SUPPORT
                infoDanger > 0 -> MountMethodOutcome.DANGER
                infoObserved -> MountMethodOutcome.SUPPORT
                else -> MountMethodOutcome.CLEAN
            },
            detail = "Mountinfo root-field, propagation, mount-ID, and namespace-consistency checks.",
            kind = MountMethodKind.PROC_MOUNTINFO,
            summaryKind = when {
                !snapshot.mountInfoReadable -> MountMethodSummaryKind.UNAVAILABLE
                infoDanger > 0 -> MountMethodSummaryKind.HITS
                infoObserved -> MountMethodSummaryKind.OBSERVATION
                else -> MountMethodSummaryKind.CLEAN
            },
            summaryCount = infoDanger.takeIf { it > 0 },
            detailKind = MountMethodDetailKind.FIXED,
        ),
        MountMethodResult(
            label = "Filesystem probes",
            summary = when {
                !snapshot.filesystemsReadable && !snapshot.mountsReadable -> "Partial"
                snapshot.systemFsTypeAnomaly -> "Overlayfs system"
                fsWarning > 0 -> "$fsWarning signal(s)"
                snapshot.overlayfsKernelSupport -> "Support present"
                else -> "Clean"
            },
            outcome = when {
                snapshot.systemFsTypeAnomaly -> MountMethodOutcome.WARNING
                fsWarning > 0 -> MountMethodOutcome.WARNING
                snapshot.overlayfsKernelSupport -> MountMethodOutcome.SUPPORT
                !snapshot.filesystemsReadable && !snapshot.mountsReadable -> MountMethodOutcome.SUPPORT
                else -> MountMethodOutcome.CLEAN
            },
            detail = "Overlayfs support, system filesystem type, and suspicious tmpfs sizing checks.",
            kind = MountMethodKind.FILESYSTEM_PROBES,
            summaryKind = when {
                !snapshot.filesystemsReadable && !snapshot.mountsReadable -> MountMethodSummaryKind.PARTIAL
                snapshot.systemFsTypeAnomaly -> MountMethodSummaryKind.OVERLAYFS_SYSTEM
                fsWarning > 0 -> MountMethodSummaryKind.SIGNALS
                snapshot.overlayfsKernelSupport -> MountMethodSummaryKind.SUPPORT_PRESENT
                else -> MountMethodSummaryKind.CLEAN
            },
            summaryCount = fsWarning.takeIf { it > 0 },
            detailKind = MountMethodDetailKind.FIXED,
        ),
        MountMethodResult(
            label = "statx cross-check",
            summary = when {
                literalMountIdMismatch -> "Literal mount ID differs"
                !snapshot.statxSupported -> "Unavailable"
                !snapshot.mountInfoReadable -> "Partial"
                snapshot.statxMntIdMismatch || snapshot.statxMountRootAnomaly -> "Observation"
                snapshot.statxMountRootAttribute -> "Mount root"
                else -> "Clean"
            },
            outcome = when {
                literalMountIdMismatch -> MountMethodOutcome.DANGER
                !snapshot.statxSupported || !snapshot.mountInfoReadable -> MountMethodOutcome.SUPPORT
                snapshot.statxMntIdMismatch || snapshot.statxMountRootAnomaly -> MountMethodOutcome.SUPPORT
                snapshot.statxMountRootAttribute -> MountMethodOutcome.SUPPORT
                else -> MountMethodOutcome.CLEAN
            },
            detail = "Reports returned statx mount-ID and mount-root fields. Missing fields or syscall errors limit coverage; non-atomic differences do not establish tampering.",
            kind = MountMethodKind.STATX_CROSS_CHECK,
            summaryKind = when {
                literalMountIdMismatch -> MountMethodSummaryKind.LITERAL_MOUNT_ID_DIFFERS
                !snapshot.statxSupported -> MountMethodSummaryKind.UNAVAILABLE
                !snapshot.mountInfoReadable -> MountMethodSummaryKind.PARTIAL
                snapshot.statxMntIdMismatch || snapshot.statxMountRootAnomaly -> MountMethodSummaryKind.OBSERVATION
                snapshot.statxMountRootAttribute -> MountMethodSummaryKind.MOUNT_ROOT
                else -> MountMethodSummaryKind.CLEAN
            },
            detailKind = MountMethodDetailKind.FIXED,
        ),
    )
}
