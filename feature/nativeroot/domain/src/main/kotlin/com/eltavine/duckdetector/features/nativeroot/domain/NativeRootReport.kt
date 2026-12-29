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

enum class NativeRootStage {
    LOADING,
    READY,
    FAILED,
}

enum class NativeRootGroup(
    val label: String,
) {
    SYSCALL("Native probes"),
    SIDE_CHANNEL("Native probes"),
    PATH("Runtime artifacts"),
    PROCESS("Runtime artifacts"),
    PACKAGE("Runtime artifacts"),
    KERNEL("Kernel traces"),
    PROPERTY("Property residue"),
}

enum class NativeRootFindingSeverity(
    val label: String,
) {
    DANGER("Danger"),
    WARNING("Review"),
    INFO("Info"),
}

enum class NativeRootMethodOutcome {
    CLEAN,
    DETECTED,
    WARNING,
    SUPPORT,
}

data class NativeRootFinding(
    val id: String,
    val label: String,
    val value: String,
    val detail: String,
    val group: NativeRootGroup,
    val severity: NativeRootFindingSeverity,
    val detailMonospace: Boolean = false,
    val copy: NativeRootFindingCopy? = null,
    val coverage: NativeRootFindingCoverage = NativeRootFindingCoverage.NONE,
    val legacyPtyOutcome: NativeRootLegacyPtyOutcome = NativeRootLegacyPtyOutcome.NONE,
    val permissionBoundaryOutcome: NativeRootPermissionBoundaryOutcome =
        NativeRootPermissionBoundaryOutcome.NONE,
    val kind: NativeRootFindingKind = NativeRootFindingKind.RAW,
)

/** The methods a Native Root scan reports; [label] is the key each method is listed under. */
enum class NativeRootMethod(val label: String) {
    KSU_READONLY_SUPERCALL("ksuReadonlySupercall"),
    NR_SUPERCALL_PROBE("__NR_supercall probe"),
    KERNELPATCH_SUPERKEY("kernelpatch superkey"),
    DEVPTS_PERMISSION_CHECK("devpts permission check"),
    PERMISSION_BOUNDARY_CHECK("permission boundary check"),
    PRCTL_PROBE("prctlProbe"),
    SUSFS_SIDE_CHANNEL("susfsSideChannel"),
    SELF_PROCESS_IOC("selfProcessIoc"),
    ISOLATED_MOUNT_DRIFT("isolatedMountDrift"),
    KSU_MANAGER_FINGERPRINT("ksuManagerFingerprint"),
    KSU_THRONE_HUNT("ksuThroneHunt"),
    RUNTIME_ARTIFACTS("runtimeArtifacts"),
    CGROUP_LEAKAGE("cgroupLeakage"),
    KERNEL_TRACES("kernelTraces"),
    PROPERTY_RESIDUE("propertyResidue"),
    TEMP_ROOT_ARTIFACTS("tempRootArtifacts"),
    NATIVE_LIBRARY("nativeLibrary"),
    SIGNAL_SUMMARY("signalSummary"),
    KSU_WRAPPER_REFERENCE_LEAK("ksuWrapperReferenceLeak"),
    SELF_UIDS("Process credentials"),
    PRIVILEGED_IDENTITY("Privileged package identity"),
    SOCK_DIAG("Netlink diagnostic socket"),
    PAGE_PAIR("Isolated page residency (experimental)"),
}

data class NativeRootMethodResult(
    val method: NativeRootMethod,
    val summary: String,
    val outcome: NativeRootMethodOutcome,
    val detail: String,
    val copy: NativeRootMethodCopy? = null,
) {
    val label: String
        get() = method.label
}

data class NativeRootReport(
    val stage: NativeRootStage,
    val findings: List<NativeRootFinding>,
    val rootDetected: Boolean,
    val kernelSuDetected: Boolean,
    val aPatchDetected: Boolean,
    val magiskDetected: Boolean,
    val susfsDetected: Boolean,
    val kernelSuVersion: Long,
    val nativeAvailable: Boolean,
    val prctlProbeHit: Boolean,
    val susfsProbeHit: Boolean,
    val pathHitCount: Int,
    val pathCheckCount: Int,
    /** Rules whose parent directory this process may not search, so their absence is unknown. */
    val pathDeniedCount: Int = 0,
    val processHitCount: Int,
    val processCheckedCount: Int,
    val processDeniedCount: Int,
    val cgroupAvailable: Boolean,
    val cgroupPathCheckCount: Int,
    val cgroupAccessiblePathCount: Int,
    val cgroupProcessCheckedCount: Int,
    val cgroupProcDeniedCount: Int,
    val cgroupHitCount: Int,
    val kernelHitCount: Int,
    val kernelSourceCount: Int,
    val propertyHitCount: Int,
    val propertyCheckCount: Int,
    val methods: List<NativeRootMethodResult>,
    val errorMessage: String? = null,
    val kernelPatchSideChannel: Boolean = false,
    val kernelPatchSuperkey: Boolean = false,
    val kernelPatchSuperkeyAvailable: Boolean = false,
    val kernelPatchSuperkeyCheckedCount: Int = 0,
    val kernelPatchSuperkeyHitCount: Int = 0,
    val kernelPatchSuperkeyDetail: String = "",
    val ksuSupercallAttempted: Boolean = false,
    val ksuSupercallProbeHit: Boolean = false,
    val ksuSupercallBlocked: Boolean = false,
    val ksuSupercallSafeMode: Boolean = false,
    val ksuSupercallLkm: Boolean = false,
    val ksuSupercallLateLoad: Boolean = false,
    val ksuSupercallPrBuild: Boolean = false,
    val ksuSupercallManager: Boolean = false,
    val selfSuDomain: Boolean = false,
    val selfContext: String = "",
    val selfKsuDriverFdCount: Int = 0,
    val selfKsuFdwrapperFdCount: Int = 0,
    val isolatedMountProbeAvailable: Boolean = false,
    val mainMountNamespaceInode: String = "",
    val isolatedMountNamespaceInode: String = "",
    val mountDriftSignalCount: Int = 0,
    val mountAnchorDriftCount: Int = 0,
    val ksuManagerPackagePresent: Boolean = false,
    val ksuManagerTraitHitCount: Int = 0,
    val ksuManagerVisibilityRestricted: Boolean = false,
    val ksuManagerVisibilityUnknown: Boolean = false,
    val tempRootDetected: Boolean = false,
    val tempRootCveExploitDetected: Boolean = false,
    val tempRootArtifactHitCount: Int = 0,
    val tempRootArtifactCheckCount: Int = 0,
    val ksuThroneHuntAvailable: Boolean = false,
    val ksuThroneHuntWatchDenied: Boolean = false,
    val ksuThroneHuntPackageDirectory: String = "",
    val ksuThroneHuntOpenCount: Int = 0,
    val ksuThroneHuntAccessCount: Int = 0,
    val ksuThroneHuntStimulusApplied: Boolean = false,
    val ksuThroneHuntCollectionOutcome: String = "COLLECTED",
    val ksuThroneHuntCollectionDetail: String = "",
    val ksuThroneHuntFailureStage: String = "READY",
    val ksuThroneHuntBaselineHitCount: Int = 0,
    val ksuThroneHuntRawEventCount: Int = 0,
    val ksuThroneHuntInvalidEventCount: Int = 0,
    val ksuThroneHuntWatchDescriptor: Int = -1,
    val ksuThroneHuntStimulusDetail: String = "",
    val ksuThroneHuntDiagnosticDetail: String = "",
    val srcuTiming: SrcuTimingObservation = SrcuTimingObservation(),
    val initRcTiming: InitRcTimingObservation = InitRcTimingObservation(),
    val kernelSuTiming: KernelSuTimingObservation = KernelSuTimingObservation(),
    val kernelSuSyscallTiming: KernelSuSyscallTimingObservation = KernelSuSyscallTimingObservation(),
    val wrapperLeak: KernelSuWrapperLeakObservation = KernelSuWrapperLeakObservation(),
) {
    val directFindings: List<NativeRootFinding>
        get() = findings.filter { it.group == NativeRootGroup.SYSCALL || it.group == NativeRootGroup.SIDE_CHANNEL }

    val runtimeFindings: List<NativeRootFinding>
        get() = findings.filter {
            it.group == NativeRootGroup.PATH ||
                    it.group == NativeRootGroup.PROCESS ||
                    it.group == NativeRootGroup.PACKAGE
        }

    val cgroupFindings: List<NativeRootFinding>
        get() = findings.filter { it.id.startsWith("cgroup_") }

    val kernelFindings: List<NativeRootFinding>
        get() = findings.filter { it.group == NativeRootGroup.KERNEL }

    val propertyFindings: List<NativeRootFinding>
        get() = findings.filter { it.group == NativeRootGroup.PROPERTY }

    val dangerFindingCount: Int
        get() = findings.count { it.severity == NativeRootFindingSeverity.DANGER } +
            (if (kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN) 1 else 0) +
            (if (kernelSuSyscallTiming.detected) 1 else 0)

    val warningFindingCount: Int
        get() = findings.count { it.severity == NativeRootFindingSeverity.WARNING } +
            (if (srcuTiming.analysis.verdict == SrcuTimingVerdict.REPEATABLE_DELAY) 1 else 0) +
            (if (wrapperLeak.verdict == WrapperLeakVerdict.REPEATED_GROWTH) 1 else 0)

    val hasDangerFindings: Boolean
        get() = dangerFindingCount > 0

    val hasWarningFindings: Boolean
        get() = warningFindingCount > 0

    // Raw directory event count; inotify cannot identify the accessor or establish root.
    val ksuThroneHuntHitCount: Int
        get() = ksuThroneHuntOpenCount + ksuThroneHuntAccessCount

    @Deprecated("Directory events cannot identify KernelSU; inspect the diagnostic counters instead.")
    val ksuThroneHuntDetected: Boolean
        get() = false

    val detectedFamilies: List<String>
        get() = buildList {
            if (kernelSuDetected) add("KSU")
            if (aPatchDetected) add("AP")
            if (magiskDetected) add("Mg")
            if (susfsDetected && !contains("SUSFS")) add("SUSFS")
            if (tempRootDetected && !contains("TempRoot")) add("TempRoot")
            if (rootDetected && !kernelSuDetected && !aPatchDetected && !magiskDetected && !tempRootDetected) add("Root")
        }

    companion object {
        fun loading(): NativeRootReport {
            return NativeRootReport(
                stage = NativeRootStage.LOADING,
                findings = emptyList(),
                rootDetected = false,
                kernelSuDetected = false,
                aPatchDetected = false,
                magiskDetected = false,
                susfsDetected = false,
                kernelSuVersion = 0L,
                nativeAvailable = true,
                prctlProbeHit = false,
                susfsProbeHit = false,
                pathHitCount = 0,
                pathCheckCount = 0,
                processHitCount = 0,
                processCheckedCount = 0,
                processDeniedCount = 0,
                cgroupAvailable = false,
                cgroupPathCheckCount = 0,
                cgroupAccessiblePathCount = 0,
                cgroupProcessCheckedCount = 0,
                cgroupProcDeniedCount = 0,
                cgroupHitCount = 0,
                kernelHitCount = 0,
                kernelSourceCount = 0,
                propertyHitCount = 0,
                propertyCheckCount = 0,
                methods = emptyList(),
            )
        }

        fun failed(message: String): NativeRootReport {
            return loading().copy(
                stage = NativeRootStage.FAILED,
                nativeAvailable = false,
                errorMessage = message,
            )
        }
    }
}
