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
import com.eltavine.duckdetector.features.nativeroot.data.probes.KernelSuWrapperLeakProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.PtyBinderObservation
import android.content.Context
import android.os.Build
import android.os.SystemClock
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.scan.ScanExecutionGate
import com.eltavine.duckdetector.features.nativeroot.data.native.KernelSuSyscallTimingNativeBridge
import com.eltavine.duckdetector.features.nativeroot.data.native.NativeRootNativeBridge
import com.eltavine.duckdetector.features.nativeroot.data.native.NativeRootNativeFinding
import com.eltavine.duckdetector.features.nativeroot.data.probes.CgroupProcessLeakProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.InitRcTimingProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.KernelSuManagerFingerprintProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.KernelSuTimingProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.KernelSuThroneHuntProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.KernelSuThroneHuntRound
import com.eltavine.duckdetector.features.nativeroot.data.probes.MountNamespaceDriftProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.RootProcessAuditProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.SrcuTimingProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.ShellTmpMetadataProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.TempRootArtifactProbe
import com.eltavine.duckdetector.features.nativeroot.data.probes.diagnosticSocketCheck
import com.eltavine.duckdetector.features.nativeroot.data.probes.lookupPackageIdentity
import com.eltavine.duckdetector.features.nativeroot.data.probes.observePagePair
import com.eltavine.duckdetector.features.nativeroot.data.probes.readSelfCredentials
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFinding
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCoverage
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingKind
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingSeverity
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootGroup
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootReport
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootStage
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.coroutines.cancellation.CancellationException

class NativeRootRepository(
    context: Context? = null,
    private val nativeBridge: NativeRootNativeBridge = NativeRootNativeBridge(),
    private val shellTmpMetadataProbe: ShellTmpMetadataProbe = ShellTmpMetadataProbe(),
    private val rootProcessAuditProbe: RootProcessAuditProbe = RootProcessAuditProbe(),
    private val cgroupProcessLeakProbe: CgroupProcessLeakProbe = CgroupProcessLeakProbe(),
    private val mountNamespaceDriftProbe: MountNamespaceDriftProbe = MountNamespaceDriftProbe(
        context?.applicationContext
    ),
    private val kernelSuManagerFingerprintProbe: KernelSuManagerFingerprintProbe =
        KernelSuManagerFingerprintProbe(context?.applicationContext),
    private val tempRootArtifactProbe: TempRootArtifactProbe = TempRootArtifactProbe(),
    private val throneHuntRound: KernelSuThroneHuntRound = KernelSuThroneHuntRound(
        context?.applicationContext
    ),
    private val throneHuntProbe: KernelSuThroneHuntProbe = KernelSuThroneHuntProbe(),
    private val srcuTimingProbe: SrcuTimingProbe = SrcuTimingProbe(context?.applicationContext),
    private val initRcTimingProbe: InitRcTimingProbe = InitRcTimingProbe(context?.applicationContext),
    private val wrapperLeakProbe: KernelSuWrapperLeakProbe = KernelSuWrapperLeakProbe(),
    private val kernelSuTimingProbe: KernelSuTimingProbe = KernelSuTimingProbe(context?.applicationContext),
    private val kernelSuSyscallTimingBridge: KernelSuSyscallTimingNativeBridge = KernelSuSyscallTimingNativeBridge(),
) : DetectorScanner<NativeRootReport> {

    private val appContext = context?.applicationContext

    override suspend fun scan(): NativeRootReport = withContext(Dispatchers.IO) {
        try {
            ScanExecutionGate.shared { scanInternal() }
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (throwable: Throwable) {
            if (throwable is kotlinx.coroutines.CancellationException) throw throwable
            NativeRootReport.failed(throwable.message ?: "Native Root scan failed.")
        }
    }

    internal suspend fun scanInternal(): NativeRootReport {
        val scanStartedAt = SystemClock.elapsedRealtime()
        val snapshot = nativeBridge.collectBaseSnapshot()
        val ptyBinder = PtyBinderObservation.run(appContext)
        val shellTmpResult = shellTmpMetadataProbe.run()
        val rootProcessResult = rootProcessAuditProbe.collect(appContext?.let { it::lookupPackageIdentity })
        val checks = listOf(
            readSelfCredentials(nativeBridge.threadUids()),
            observePagePair(appContext, snapshot),
            diagnosticSocketCheck(snapshot.selfContext, Build.VERSION.SDK_INT),
            rootProcessResult.identity ?: NativeRootMethodResult(NativeRootMethod.PRIVILEGED_IDENTITY,
                "Unavailable", NativeRootMethodOutcome.SUPPORT, "No package context or process enumeration.",
                copy = NativeRootMethodCopy(
                    summary = DomainCopyText.Message(NativeRootCopyId.VALUE_UNAVAILABLE),
                    detail = DomainCopyText.Message(NativeRootCopyId.PRIVILEGED_IDENTITY_ENV_UNAVAILABLE),
                )),
        )
        val cgroupResult = cgroupProcessLeakProbe.run()
        val mountNamespaceResult = mountNamespaceDriftProbe.run()
        val managerFingerprintResult = kernelSuManagerFingerprintProbe.run()
        val tempRootArtifactResult = tempRootArtifactProbe.run()
        val wrapperLeak = wrapperLeakProbe.collect()
        val initRcTiming = initRcTimingProbe.collect()
        // Stimuli run last, serially. The timing experiments precede the asynchronous MIME
        // rewrite so this detector cannot introduce its own delayed write into the idle controls.
        val srcuTiming = srcuTimingProbe.collect()
        val kernelSuSyscallTiming = kernelSuSyscallTimingBridge.collect()
        val kernelSuTiming = kernelSuTimingProbe.collect()
        // Drain participating scans before the short procfs experiment. Run before
        // the asynchronous MIME stimulus; neither phase changes the legacy cutoff.
        val sulistFinding = nativeBridge.collectSulistFinding()
        val nativeFindings = (snapshot.findings + sulistFinding).mapIndexed { index, finding ->
            finding.toDomainFinding(index)
        }
        val throneHuntRoundResult = throneHuntRound.run(scanStartedAt)
        val throneHuntResult = throneHuntProbe.run(throneHuntRoundResult)
        val findings = (
            nativeFindings + listOf(ptyBinder) +
                    shellTmpResult.findings +
                    rootProcessResult.findings +
                    cgroupResult.findings +
                    mountNamespaceResult.findings +
                    managerFingerprintResult.findings +
                    tempRootArtifactResult.findings +
                    throneHuntResult.findings
                ).map { it.withTypedSemantics() }

        val warnings = checks.filter { it.outcome == NativeRootMethodOutcome.WARNING }.map { check ->
            NativeRootFinding(
                id = "native_root_${check.method.name.lowercase()}",
                label = check.label, value = check.summary, detail = check.detail,
                group = when (check.method) {
                    NativeRootMethod.SOCK_DIAG, NativeRootMethod.PAGE_PAIR -> NativeRootGroup.SYSCALL
                    else -> NativeRootGroup.PROCESS
                },
                severity = NativeRootFindingSeverity.WARNING,
                copy = check.copy?.let {
                    NativeRootFindingCopy(
                        label = it.label ?: check.method.displayLabel(),
                        value = it.summary,
                        detail = it.detail,
                    )
                },
            )
        }
        val allFindings = findings + warnings
        return NativeRootReport(
            stage = NativeRootStage.READY,
            initRcTiming = initRcTiming,
            wrapperLeak = wrapperLeak,
            srcuTiming = srcuTiming,
            kernelSuTiming = kernelSuTiming,
            kernelSuSyscallTiming = kernelSuSyscallTiming,
            findings = allFindings,
            rootDetected = snapshot.rootDetected,
            kernelSuDetected = snapshot.kernelSuDetected,
            aPatchDetected = snapshot.aPatchDetected,
            magiskDetected = snapshot.magiskDetected,
            susfsDetected = snapshot.susfsDetected,
            kernelSuVersion = snapshot.kernelSuVersion,
            nativeAvailable = snapshot.available,
            prctlProbeHit = snapshot.prctlProbeHit,
            susfsProbeHit = snapshot.susfsProbeHit,
            pathHitCount = snapshot.pathHitCount + shellTmpResult.hitCount,
            pathCheckCount = snapshot.pathCheckCount + shellTmpResult.checkedCount,
            pathDeniedCount = snapshot.pathDeniedCount,
            processHitCount = snapshot.processHitCount + rootProcessResult.hitCount,
            processCheckedCount = snapshot.processCheckedCount + rootProcessResult.checkedCount,
            processDeniedCount = snapshot.processDeniedCount + rootProcessResult.deniedCount,
            cgroupAvailable = cgroupResult.available,
            cgroupPathCheckCount = cgroupResult.pathCheckCount,
            cgroupAccessiblePathCount = cgroupResult.accessiblePathCount,
            cgroupProcessCheckedCount = cgroupResult.processCheckedCount,
            cgroupProcDeniedCount = cgroupResult.procDeniedCount,
            cgroupHitCount = cgroupResult.hitCount,
            kernelHitCount = snapshot.kernelHitCount,
            kernelSourceCount = snapshot.kernelSourceCount,
            propertyHitCount = snapshot.propertyHitCount,
            propertyCheckCount = snapshot.propertyCheckCount,
            methods = buildMethods(
                snapshot = snapshot,
                findings = allFindings,
                shellTmpDetail = shellTmpResult.detail,
                rootProcessDetail = rootProcessResult.detail,
                shellTmpDetailCopy = shellTmpResult.detailCopy,
                rootProcessDetailCopy = rootProcessResult.detailCopy,
                cgroupResult = cgroupResult,
                mountNamespaceResult = mountNamespaceResult,
                managerFingerprintResult = managerFingerprintResult,
                tempRootArtifactResult = tempRootArtifactResult,
                throneHuntResult = throneHuntResult,
            ) + checks.map { check ->
                val current = check.copy ?: return@map check
                check.copy(copy = current.copy(label = check.method.displayLabel()))
            },
            kernelPatchSideChannel = snapshot.kernelPatchSideChannel,
            kernelPatchSuperkey = snapshot.kernelPatchSuperkey,
            kernelPatchSuperkeyAvailable = snapshot.kernelPatchSuperkeyAvailable,
            kernelPatchSuperkeyCheckedCount = snapshot.kernelPatchSuperkeyCheckedCount,
            kernelPatchSuperkeyHitCount = snapshot.kernelPatchSuperkeyHitCount,
            kernelPatchSuperkeyDetail = snapshot.kernelPatchSuperkeyDetail,
            ksuSupercallAttempted = snapshot.ksuSupercallAttempted,
            ksuSupercallProbeHit = snapshot.ksuSupercallProbeHit,
            ksuSupercallBlocked = snapshot.ksuSupercallBlocked,
            ksuSupercallSafeMode = snapshot.ksuSupercallSafeMode,
            ksuSupercallLkm = snapshot.ksuSupercallLkm,
            ksuSupercallLateLoad = snapshot.ksuSupercallLateLoad,
            ksuSupercallPrBuild = snapshot.ksuSupercallPrBuild,
            ksuSupercallManager = snapshot.ksuSupercallManager,
            selfSuDomain = snapshot.selfSuDomain,
            selfContext = snapshot.selfContext,
            selfKsuDriverFdCount = snapshot.selfKsuDriverFdCount,
            selfKsuFdwrapperFdCount = snapshot.selfKsuFdwrapperFdCount,
            isolatedMountProbeAvailable = mountNamespaceResult.isolatedProcessAvailable,
            mainMountNamespaceInode = mountNamespaceResult.mainNamespaceInode,
            isolatedMountNamespaceInode = mountNamespaceResult.isolatedNamespaceInode,
            mountDriftSignalCount = mountNamespaceResult.signalCount,
            mountAnchorDriftCount = mountNamespaceResult.mountAnchorDriftCount,
            ksuManagerPackagePresent = managerFingerprintResult.packagePresent,
            ksuManagerTraitHitCount = managerFingerprintResult.traitHitCount,
            ksuManagerVisibilityRestricted = managerFingerprintResult.visibilityRestricted,
            ksuManagerVisibilityUnknown = managerFingerprintResult.visibilityUnknown,
            tempRootDetected = tempRootArtifactResult.tempRootDetected,
            tempRootCveExploitDetected = tempRootArtifactResult.cveExploitDetected,
            tempRootArtifactHitCount = tempRootArtifactResult.hitCount,
            tempRootArtifactCheckCount = tempRootArtifactResult.checkedCount,
            ksuThroneHuntAvailable = throneHuntResult.available,
            ksuThroneHuntWatchDenied = throneHuntResult.watchDenied,
            ksuThroneHuntPackageDirectory = throneHuntResult.packageDirectory,
            ksuThroneHuntOpenCount = throneHuntResult.directoryOpenCount,
            ksuThroneHuntAccessCount = throneHuntResult.directoryAccessCount,
            ksuThroneHuntStimulusApplied = throneHuntRoundResult.stimulusApplied,
            ksuThroneHuntCollectionOutcome = throneHuntResult.collection.outcome.name,
            ksuThroneHuntCollectionDetail = throneHuntResult.collection.detail,
            ksuThroneHuntFailureStage = throneHuntResult.failureStage,
            ksuThroneHuntBaselineHitCount = throneHuntResult.baselineHitCount,
            ksuThroneHuntRawEventCount = throneHuntResult.rawEventCount,
            ksuThroneHuntInvalidEventCount = throneHuntResult.invalidEventCount,
            ksuThroneHuntWatchDescriptor = throneHuntResult.watchDescriptor,
            ksuThroneHuntStimulusDetail = throneHuntResult.stimulusDetail,
            ksuThroneHuntDiagnosticDetail = throneHuntResult.detail,
        )
    }

    internal fun NativeRootNativeFinding.toDomainFinding(
        index: Int,
    ): NativeRootFinding {
        val kind = nativeFindingKind(label)
        return NativeRootFinding(
            id = "${group.lowercase()}_$index",
            kind = kind,
            label = label,
            value = value,
            detail = detail,
            group = groupFromRaw(group),
            severity = severityFromRaw(severity),
            detailMonospace = true,
            copy = copy,
            coverage = nativeFindingCoverage(kind, value),
        )
    }

    private fun groupFromRaw(
        raw: String,
    ): NativeRootGroup {
        return when (raw) {
            "SYSCALL" -> NativeRootGroup.SYSCALL
            "SIDE_CHANNEL" -> NativeRootGroup.SIDE_CHANNEL
            "PATH" -> NativeRootGroup.PATH
            "PROCESS" -> NativeRootGroup.PROCESS
            "PACKAGE" -> NativeRootGroup.PACKAGE
            "KERNEL" -> NativeRootGroup.KERNEL
            "PROPERTY" -> NativeRootGroup.PROPERTY
            else -> NativeRootGroup.KERNEL
        }
    }

    private fun severityFromRaw(
        raw: String,
    ): NativeRootFindingSeverity {
        return when (raw) {
            "DANGER" -> NativeRootFindingSeverity.DANGER
            "WARNING" -> NativeRootFindingSeverity.WARNING
            else -> NativeRootFindingSeverity.INFO
        }
    }
}

/** Native wire protocol -> stable typed finding kind (producer boundary only). */
private fun nativeFindingKind(label: String): NativeRootFindingKind = when (label) {
    "KSU supercall" -> NativeRootFindingKind.KSU_SUPERCALL
    "KSU safe mode" -> NativeRootFindingKind.KSU_SAFE_MODE
    "KernelPatch superkey read" -> NativeRootFindingKind.KERNELPATCH_SUPERKEY_READ
    "System Call Filtered" -> NativeRootFindingKind.SYSTEM_CALL_FILTERED
    "Supercall key-length timing ratio" -> NativeRootFindingKind.SUPERCALL_TIMING_RATIO
    "statx/fstatat latency unavailable" -> NativeRootFindingKind.STATX_UNAVAILABLE
    "statx/fstatat timing observation" -> NativeRootFindingKind.STATX_OBSERVATION
    "Procfs child atime observation" -> NativeRootFindingKind.PROCFS_ATIME
    "SUSFS side-channel" -> NativeRootFindingKind.SUSFS_SIDE_CHANNEL
    "setresuid privilege change" -> NativeRootFindingKind.SETRESUID
    "KernelSU prctl" -> NativeRootFindingKind.KERNELSU_PRCTL
    "App PTY Binder transfer" -> NativeRootFindingKind.APP_PTY
    "AF_NETLINK MAC Leak" -> NativeRootFindingKind.NETLINK_MAC_LEAK
    "AF_NETLINK Neighbor Leak" -> NativeRootFindingKind.NETLINK_NEIGHBOR_LEAK
    "RTM_GETLINK send accepted" -> NativeRootFindingKind.RTM_ACCEPTED
    "RTM_GETLINK send coverage limited" -> NativeRootFindingKind.RTM_COVERAGE_LIMITED
    "NativeTest APatch mincore" -> NativeRootFindingKind.APATCH_MINCORE
    "NativeTest APatch timing" -> NativeRootFindingKind.APATCH_TIMING
    "Cgroup UID mismatch" -> NativeRootFindingKind.CGROUP_UID_MISMATCH
    "Selective cgroup visibility" -> NativeRootFindingKind.CGROUP_VISIBILITY
    "Isolated mount anchor drift" -> NativeRootFindingKind.MOUNT_ANCHOR_DRIFT
    "Isolated mount namespace drift" -> NativeRootFindingKind.MOUNT_NAMESPACE_DRIFT
    "KernelSU manager manifest" -> NativeRootFindingKind.KSU_MANAGER_MANIFEST
    "Root manager process" -> NativeRootFindingKind.ROOT_MANAGER_PROCESS
    "Unexpected root process" -> NativeRootFindingKind.UNEXPECTED_ROOT_PROCESS
    "Shell tmp ownership" -> NativeRootFindingKind.SHELL_TMP_OWNER
    "Shell tmp mode" -> NativeRootFindingKind.SHELL_TMP_MODE
    "Shell tmp inode" -> NativeRootFindingKind.SHELL_TMP_INODE
    "Temp root artifact" -> NativeRootFindingKind.TEMP_ROOT_ARTIFACT
    "Temp root CVE exploit artifact" -> NativeRootFindingKind.TEMP_ROOT_CVE_ARTIFACT
    "LSPosed root-context process" -> NativeRootFindingKind.LSPOSED_ROOT_CONTEXT
    else -> NativeRootFindingKind.RAW
}

private fun nativeFindingCoverage(
    kind: NativeRootFindingKind,
    value: String,
): NativeRootFindingCoverage = when (kind) {
    NativeRootFindingKind.STATX_UNAVAILABLE -> when (value) {
        "Unavailable" -> NativeRootFindingCoverage.UNAVAILABLE
        "Inconclusive" -> NativeRootFindingCoverage.COVERAGE_LIMITED
        else -> NativeRootFindingCoverage.NONE
    }
    NativeRootFindingKind.APATCH_MINCORE,
    NativeRootFindingKind.APATCH_TIMING,
    NativeRootFindingKind.PROCFS_ATIME -> if (value == "Unavailable") {
        NativeRootFindingCoverage.UNAVAILABLE
    } else {
        NativeRootFindingCoverage.NONE
    }
    else -> NativeRootFindingCoverage.NONE
}
