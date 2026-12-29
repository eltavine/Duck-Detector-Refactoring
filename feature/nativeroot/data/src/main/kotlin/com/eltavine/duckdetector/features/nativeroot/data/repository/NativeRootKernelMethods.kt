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

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import com.eltavine.duckdetector.features.nativeroot.data.native.SusfsProbeOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFinding
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootLegacyPtyOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootPermissionBoundaryOutcome

internal fun NativeRootMethodEvidence.kernelInterfaceMethods(): List<NativeRootMethodResult> = listOf(
    ksuSupercallMethod(),
    nrSupercallMethod(),
    kernelPatchSuperkeyMethod(),
    devptsPermissionMethod(),
    permissionBoundaryMethod(),
    prctlMethod(),
    susfsMethod(),
    selfProcessMethod(),
)

private val NativeRootMethodEvidence.legacyPty: NativeRootFinding?
    get() = findings.firstOrNull { it.id == "legacy_pty_binder" }

private fun NativeRootMethodEvidence.ksuSupercallMethod(): NativeRootMethodResult {
    val summary = when {
        snapshot.ksuSupercallProbeHit && snapshot.kernelSuVersion > 0L -> "v${snapshot.kernelSuVersion}"
        snapshot.ksuSupercallProbeHit -> "Detected"
        snapshot.ksuSupercallBlocked -> "Blocked"
        snapshot.ksuSupercallAttempted -> "Clean"
        else -> "Unavailable"
    }
    val copySummary = when {
        snapshot.ksuSupercallProbeHit && snapshot.kernelSuVersion > 0L ->
            DomainCopyText.Message(NativeRootCopyId.M_SUPERCALL_VERSION, DomainCopyArg.Literal(snapshot.kernelSuVersion.toString()))
        snapshot.ksuSupercallProbeHit -> DomainCopyText.Message(NativeRootCopyId.VALUE_DETECTED)
        snapshot.ksuSupercallBlocked -> DomainCopyText.Message(NativeRootCopyId.VALUE_BLOCKED)
        snapshot.ksuSupercallAttempted -> DomainCopyText.Message(NativeRootCopyId.VALUE_CLEAN)
        else -> DomainCopyText.Message(NativeRootCopyId.VALUE_UNAVAILABLE)
    }
    val intro = "Uses a sacrificial child process to request a temporary [ksu_driver] fd through the KernelSU reboot-magic install path, then calls GET_INFO and CHECK_SAFEMODE without manager/root privileges."
    val detail = buildString {
        append(intro)
        if (snapshot.ksuSupercallBlocked) {
            append("\nThe device seccomp policy trapped reboot() for the helper process before a [ksu_driver] fd could be installed.")
        } else if (snapshot.ksuSupercallProbeHit) {
            append("\nFlags:")
            append(if (snapshot.ksuSupercallLkm) " LKM" else " non-LKM")
            append(if (snapshot.ksuSupercallLateLoad) ", late-load" else ", early-load")
            if (snapshot.ksuSupercallPrBuild) append(", PR build")
            if (snapshot.ksuSupercallManager) append(", manager context")
            append("\nSafe mode: ")
            append(if (snapshot.ksuSupercallSafeMode) "enabled" else "disabled")
        } else if (!snapshot.ksuSupercallAttempted) {
            append("\nThe helper process did not return a valid result, so this direct probe stayed unavailable.")
        }
    }
    val copyDetail = when {
        snapshot.ksuSupercallBlocked -> DomainCopyText.Message(NativeRootCopyId.M_SUPERCALL_DETAIL_BLOCKED)
        snapshot.ksuSupercallProbeHit -> {
            val flags = buildString {
                append(if (snapshot.ksuSupercallLkm) "LKM" else "non-LKM")
                append(if (snapshot.ksuSupercallLateLoad) ", late-load" else ", early-load")
                if (snapshot.ksuSupercallPrBuild) append(", PR build")
                if (snapshot.ksuSupercallManager) append(", manager context")
            }
            val safeMode = DomainCopyText.Message(
                if (snapshot.ksuSupercallSafeMode) NativeRootCopyId.M_SAFE_MODE_ENABLED
                else NativeRootCopyId.M_SAFE_MODE_DISABLED,
            )
            DomainCopyText.Message(
                NativeRootCopyId.M_SUPERCALL_DETAIL_HIT,
                DomainCopyArg.Literal(flags),
                DomainCopyArg.Nested(safeMode),
            )
        }
        snapshot.ksuSupercallAttempted -> DomainCopyText.Message(NativeRootCopyId.M_SUPERCALL_DETAIL_CLEAN)
        else -> DomainCopyText.Message(NativeRootCopyId.M_SUPERCALL_DETAIL_UNAVAILABLE)
    }
    val outcome = when {
        snapshot.ksuSupercallProbeHit -> NativeRootMethodOutcome.DETECTED
        snapshot.ksuSupercallBlocked -> NativeRootMethodOutcome.SUPPORT
        snapshot.ksuSupercallAttempted -> NativeRootMethodOutcome.CLEAN
        else -> NativeRootMethodOutcome.SUPPORT
    }
    return NativeRootMethodResult(
        method = NativeRootMethod.KSU_READONLY_SUPERCALL, summary = summary, outcome = outcome, detail = detail,
        copy = NativeRootMethodCopy(summary = copySummary, detail = copyDetail),
    )
}

private fun NativeRootMethodEvidence.nrSupercallMethod(): NativeRootMethodResult {
    val summary = when {
        !snapshot.kernelPatchSideChannelAvailable -> "Unavailable"
        snapshot.kernelPatchSideChannel -> "Elevated ratio"
        else -> "Ratio below threshold"
    }
    val copySummary = when {
        !snapshot.kernelPatchSideChannelAvailable -> DomainCopyText.Message(NativeRootCopyId.VALUE_UNAVAILABLE)
        snapshot.kernelPatchSideChannel -> DomainCopyText.Message(NativeRootCopyId.M_RATIO_ELEVATED)
        else -> DomainCopyText.Message(NativeRootCopyId.M_RATIO_BELOW)
    }
    val detail = buildString {
        append("Times arm64 syscall 45 with a 128-byte key and an empty key, and reports the full/empty ratio. ")
        append("KernelPatch commit 84169d5d6be12e589ccac81d71dcebb80b22043a reported ratios of approximately 9.3 before its fix, 1.6 after it, and 1.8 without KernelPatch; an additional reported device measured 1.94.\n")
        append("The 3.0 threshold is provisional. A ratio cancels common multiplicative scaling, but not additive syscall overhead or differences in path lookup. Cross-device detection accuracy has not been established.\n")
        append("An elevated ratio is supporting timing evidence only and does not identify APatch or KernelPatch. A lower ratio cannot exclude the older leak or KernelPatch itself. The separate superkey probe retains its own applicability limits.\n")
        append("Test Result: ${snapshot.kernelPatchSideChannelDetail}")
    }
    val copyDetail = DomainCopyText.Message(
        NativeRootCopyId.M_NR_SUPERCALL_DETAIL,
        snapshot.kernelPatchSideChannelDetailCopy.orRawLiteral(snapshot.kernelPatchSideChannelDetail),
    )
    return NativeRootMethodResult(
        method = NativeRootMethod.NR_SUPERCALL_PROBE, summary = summary,
        outcome = NativeRootMethodOutcome.SUPPORT, detail = detail,
        copy = NativeRootMethodCopy(summary = copySummary, detail = copyDetail),
    )
}

private fun NativeRootMethodEvidence.kernelPatchSuperkeyMethod(): NativeRootMethodResult {
    val summary = when {
        snapshot.kernelPatchSuperkey -> "Detected"
        !snapshot.kernelPatchSuperkeyAvailable -> "Unavailable"
        else -> "Clean"
    }
    val copySummary = when {
        snapshot.kernelPatchSuperkey -> DomainCopyText.Message(NativeRootCopyId.VALUE_DETECTED)
        !snapshot.kernelPatchSuperkeyAvailable -> DomainCopyText.Message(NativeRootCopyId.VALUE_UNAVAILABLE)
        else -> DomainCopyText.Message(NativeRootCopyId.VALUE_CLEAN)
    }
    val detail = buildString {
        append("Passes __NR_supercall an untouched anonymous page together with a length the kernel rejects before it derives a user pointer, ")
        append("so a stock kernel never reads arg0 and the page keeps its empty PTE.\n")
        append("KernelPatch reads arg0 to compare it against the superkey ahead of the syscall body, which faults the page in; mincore then reports it resident.\n")
        append("This is a state check, so it does not depend on timing or CPU frequency.\n")
        append("A positive residency hit is conclusive on any kernel version, but a negative result is only treated as Clean inside the probe's conservative faulting-uaccess scope (kernel <= 6.6). Kernel 6.7+, or an unparseable kernel release, is reported as Unavailable instead of turning a known nofault blind spot into a false Clean verdict.\n")
        append("A run with a failed page mapping, no control page, a resident control page, a pre-resident attempt, an incomplete attempt set, or a failed residency read is also reported as Unavailable rather than Clean.\n")
        append("Test Result: ${snapshot.kernelPatchSuperkeyDetail}")
    }
    val outcome = when {
        snapshot.kernelPatchSuperkey -> NativeRootMethodOutcome.DETECTED
        !snapshot.kernelPatchSuperkeyAvailable -> NativeRootMethodOutcome.SUPPORT
        else -> NativeRootMethodOutcome.CLEAN
    }
    return NativeRootMethodResult(
        method = NativeRootMethod.KERNELPATCH_SUPERKEY, summary = summary, outcome = outcome, detail = detail,
        copy = NativeRootMethodCopy(
            summary = copySummary,
            detail = DomainCopyText.Message(NativeRootCopyId.M_SUPERKEY_DETAIL, snapshot.kernelPatchSuperkeyDetailCopy.orRawLiteral(snapshot.kernelPatchSuperkeyDetail)),
        ),
    )
}

private fun NativeRootMethodEvidence.devptsPermissionMethod(): NativeRootMethodResult {
    val ptyDetected = legacyPty?.legacyPtyOutcome == NativeRootLegacyPtyOutcome.DETECTED
    val ptyUnavailable = legacyPty?.legacyPtyOutcome == NativeRootLegacyPtyOutcome.UNAVAILABLE
    val summary = when {
        snapshot.devptsAbnormalPermission -> "Detected"
        ptyDetected -> "Detected"
        ptyUnavailable -> "Partial coverage"
        snapshot.devptsAbnormalPermissionCheckedCount == 0 -> "Unavailable"
        !snapshot.devptsAbnormalPermissionAvailable -> "Limited"
        else -> "Clean"
    }
    val copySummary = when {
        snapshot.devptsAbnormalPermission || ptyDetected -> DomainCopyText.Message(NativeRootCopyId.VALUE_DETECTED)
        ptyUnavailable -> DomainCopyText.Message(NativeRootCopyId.M_PARTIAL_COVERAGE)
        snapshot.devptsAbnormalPermissionCheckedCount == 0 -> DomainCopyText.Message(NativeRootCopyId.VALUE_UNAVAILABLE)
        !snapshot.devptsAbnormalPermissionAvailable -> DomainCopyText.Message(NativeRootCopyId.VALUE_LIMITED)
        else -> DomainCopyText.Message(NativeRootCopyId.VALUE_CLEAN)
    }
    val detail = buildString {
        append("Checks /dev/pts owner uid and SELinux labels from existing PTYs plus a freshly created PTY.")
        append("\nIn a normal system, the probe should not find uid 0 PTYs or a u:object_r:ksu_file:s0 label.")
        if (!snapshot.devptsAbnormalPermission) {
            when {
                snapshot.devptsAbnormalPermissionCheckedCount == 0 ->
                    append("\nNo usable PTY sample was collected, so this probe stayed unavailable.")
                !snapshot.devptsAbnormalPermissionAvailable ->
                    append("\nThe probe ran, but coverage was partial, so this result stays support-only.")
            }
        }
        append("\nTest Result: \n")
        append(snapshot.devptsAbnormalPermissionDetail)
        legacyPty?.let { append("\nBinder FD transfer: ${it.value}. ${it.detail}") }
    }
    val note = when {
        !snapshot.devptsAbnormalPermission && snapshot.devptsAbnormalPermissionCheckedCount == 0 ->
            DomainCopyText.Message(NativeRootCopyId.M_DEVPTS_NOTE_NO_SAMPLE)
        !snapshot.devptsAbnormalPermission && !snapshot.devptsAbnormalPermissionAvailable ->
            DomainCopyText.Message(NativeRootCopyId.M_DEVPTS_NOTE_PARTIAL)
        else -> DomainCopyText.Literal("")
    }
    val binder = legacyPty?.let {
        DomainCopyText.Message(
            NativeRootCopyId.M_DEVPTS_BINDER_LINE,
            DomainCopyArg.Literal(it.value),
            DomainCopyArg.Literal(it.detail),
        )
    } ?: DomainCopyText.Literal("")
    val outcome = when {
        snapshot.devptsAbnormalPermission || ptyDetected -> NativeRootMethodOutcome.DETECTED
        ptyUnavailable || snapshot.devptsAbnormalPermissionCheckedCount == 0 ||
            !snapshot.devptsAbnormalPermissionAvailable -> NativeRootMethodOutcome.SUPPORT
        else -> NativeRootMethodOutcome.CLEAN
    }
    return NativeRootMethodResult(
        method = NativeRootMethod.DEVPTS_PERMISSION_CHECK, summary = summary, outcome = outcome, detail = detail,
        copy = NativeRootMethodCopy(
            summary = copySummary,
            detail = DomainCopyText.Message(
                NativeRootCopyId.M_DEVPTS_DETAIL,
                DomainCopyArg.Nested(note),
                snapshot.devptsAbnormalPermissionDetailCopy.orRawLiteral(snapshot.devptsAbnormalPermissionDetail),
                DomainCopyArg.Nested(binder),
            ),
        ),
    )
}

private fun NativeRootMethodEvidence.permissionBoundaryMethod(): NativeRootMethodResult {
    val accepted = findings.any { it.permissionBoundaryOutcome == NativeRootPermissionBoundaryOutcome.ACCEPTED }
    val limited = findings.any { it.permissionBoundaryOutcome == NativeRootPermissionBoundaryOutcome.COVERAGE_LIMITED }
    val summary = when {
        snapshot.permissionBoundaryDetected || accepted -> "Detected"
        limited -> "Partial coverage"
        !snapshot.permissionBoundaryAvailable -> "Unavailable"
        else -> "Clean"
    }
    val copySummary = when {
        snapshot.permissionBoundaryDetected || accepted -> DomainCopyText.Message(NativeRootCopyId.VALUE_DETECTED)
        limited -> DomainCopyText.Message(NativeRootCopyId.M_PARTIAL_COVERAGE)
        !snapshot.permissionBoundaryAvailable -> DomainCopyText.Message(NativeRootCopyId.VALUE_UNAVAILABLE)
        else -> DomainCopyText.Message(NativeRootCopyId.VALUE_CLEAN)
    }
    val detail = buildString {
        append("Checks SELinux's netlink boundaries for RTM_GETLINK and RTM_GETNEIGH.")
        append("\nAOSP policy denies RTM_GETLINK to apps targeting SDK 30 or later on Android 11 and 12 and to every app from Android 13, and denies RTM_GETNEIGH from Android 13 to apps targeting SDK 32 or later; CTS checks both. Where a denial does not apply to this process, that check is not applicable.")
        append("\nAn answered request that exposes a physical MAC or a LAN neighbour shows SELinux did not enforce the denial, which modified policy, a permissive domain or a kernel without Android's netlink patches can cause. NativeTest also treats a successful RTM_GETLINK send as positive in an applicable untrusted app, independently of whether a MAC was returned.")
        append("\nTest Result:\n")
        append(snapshot.permissionBoundaryDetail)
    }
    val outcome = when {
        snapshot.permissionBoundaryDetected || accepted -> NativeRootMethodOutcome.DETECTED
        limited || !snapshot.permissionBoundaryAvailable -> NativeRootMethodOutcome.SUPPORT
        else -> NativeRootMethodOutcome.CLEAN
    }
    return NativeRootMethodResult(
        method = NativeRootMethod.PERMISSION_BOUNDARY_CHECK, summary = summary, outcome = outcome, detail = detail,
        copy = NativeRootMethodCopy(
            summary = copySummary,
            detail = DomainCopyText.Message(NativeRootCopyId.M_PERMISSION_BOUNDARY_DETAIL, snapshot.permissionBoundaryDetailCopy.orRawLiteral(snapshot.permissionBoundaryDetail)),
        ),
    )
}

private fun NativeRootMethodEvidence.prctlMethod(): NativeRootMethodResult {
    val summary = when {
        snapshot.prctlProbeHit && snapshot.kernelSuVersion > 0L -> "v${snapshot.kernelSuVersion}"
        snapshot.prctlProbeHit -> "Detected"
        snapshot.available -> "Clean"
        else -> "Unavailable"
    }
    val copySummary = when {
        snapshot.prctlProbeHit && snapshot.kernelSuVersion > 0L ->
            DomainCopyText.Message(NativeRootCopyId.M_SUPERCALL_VERSION, DomainCopyArg.Literal(snapshot.kernelSuVersion.toString()))
        snapshot.prctlProbeHit -> DomainCopyText.Message(NativeRootCopyId.VALUE_DETECTED)
        snapshot.available -> DomainCopyText.Message(NativeRootCopyId.VALUE_CLEAN)
        else -> DomainCopyText.Message(NativeRootCopyId.VALUE_UNAVAILABLE)
    }
    val outcome = when {
        snapshot.prctlProbeHit -> NativeRootMethodOutcome.DETECTED
        snapshot.available -> NativeRootMethodOutcome.CLEAN
        else -> NativeRootMethodOutcome.SUPPORT
    }
    return NativeRootMethodResult(
        method = NativeRootMethod.PRCTL_PROBE, summary = summary, outcome = outcome,
        detail = "KernelSU magic prctl probe using option 0xDEADBEEF.",
        copy = NativeRootMethodCopy(summary = copySummary, detail = DomainCopyText.Message(NativeRootCopyId.M_PRCTL_DETAIL)),
    )
}

private fun NativeRootMethodEvidence.susfsMethod(): NativeRootMethodResult {
    val summary = when (snapshot.susfsProbeOutcome) {
        SusfsProbeOutcome.KILLED -> "SIGKILL"
        SusfsProbeOutcome.CHANGED_UID -> "UID changed"
        SusfsProbeOutcome.DENIED -> "Normal"
        SusfsProbeOutcome.NOT_OBSERVED -> "Unavailable"
    }
    val copySummary = when (snapshot.susfsProbeOutcome) {
        SusfsProbeOutcome.KILLED -> DomainCopyText.Literal("SIGKILL")
        SusfsProbeOutcome.CHANGED_UID -> DomainCopyText.Message(NativeRootCopyId.M_UID_CHANGED)
        SusfsProbeOutcome.DENIED -> DomainCopyText.Message(NativeRootCopyId.VALUE_NORMAL)
        SusfsProbeOutcome.NOT_OBSERVED -> DomainCopyText.Message(NativeRootCopyId.VALUE_UNAVAILABLE)
    }
    val detail = buildString {
        append("Fork child and attempt setresuid to a lower UID. Old SUSFS/KSU hooks can kill the child instead of returning EPERM.")
        if (snapshot.susfsProbeDetail.isNotBlank()) {
            append("\nTest Result: ")
            append(snapshot.susfsProbeDetail)
        }
    }
    val result = if (snapshot.susfsProbeDetail.isNotBlank()) {
        DomainCopyText.Message(NativeRootCopyId.M_SUSFS_DETAIL_RESULT, snapshot.susfsProbeDetailCopy.orRawLiteral(snapshot.susfsProbeDetail))
    } else {
        DomainCopyText.Literal("")
    }
    val outcome = when (snapshot.susfsProbeOutcome) {
        SusfsProbeOutcome.KILLED, SusfsProbeOutcome.CHANGED_UID -> NativeRootMethodOutcome.DETECTED
        SusfsProbeOutcome.DENIED -> NativeRootMethodOutcome.CLEAN
        SusfsProbeOutcome.NOT_OBSERVED -> NativeRootMethodOutcome.SUPPORT
    }
    return NativeRootMethodResult(
        method = NativeRootMethod.SUSFS_SIDE_CHANNEL, summary = summary, outcome = outcome, detail = detail,
        copy = NativeRootMethodCopy(
            summary = copySummary,
            detail = DomainCopyText.Message(NativeRootCopyId.M_SUSFS_DETAIL, DomainCopyArg.Nested(result)),
        ),
    )
}

private fun NativeRootMethodEvidence.selfProcessMethod(): NativeRootMethodResult {
    val residue = snapshot.selfKsuDriverFdCount + snapshot.selfKsuFdwrapperFdCount > 0
    val summary = when {
        snapshot.selfSuDomain -> "su domain"
        residue -> "FD residue"
        snapshot.selfContext.isNotBlank() -> "Normal"
        snapshot.available -> "Clean"
        else -> "Unavailable"
    }
    val copySummary = when {
        snapshot.selfSuDomain -> DomainCopyText.Message(NativeRootCopyId.M_SU_DOMAIN)
        residue -> DomainCopyText.Message(NativeRootCopyId.M_FD_RESIDUE)
        snapshot.selfContext.isNotBlank() -> DomainCopyText.Message(NativeRootCopyId.VALUE_NORMAL)
        snapshot.available -> DomainCopyText.Message(NativeRootCopyId.VALUE_CLEAN)
        else -> DomainCopyText.Message(NativeRootCopyId.VALUE_UNAVAILABLE)
    }
    val detail = buildString {
        append("Checks whether the current app process already runs in the KernelSU su SELinux domain or holds ambient [ksu_driver]/[ksu_fdwrapper] descriptors before escalation.")
        if (snapshot.selfContext.isNotBlank()) {
            append("\nContext: ")
            append(snapshot.selfContext)
        }
        append("\nDriver FDs: ")
        append(snapshot.selfKsuDriverFdCount)
        append("\nFD wrapper FDs: ")
        append(snapshot.selfKsuFdwrapperFdCount)
    }
    val contextSuffix = if (snapshot.selfContext.isNotBlank()) {
        DomainCopyText.Message(NativeRootCopyId.M_SELF_IOC_DETAIL_WITH_CONTEXT, DomainCopyArg.Literal(snapshot.selfContext))
    } else {
        DomainCopyText.Literal("")
    }
    val outcome = when {
        snapshot.selfSuDomain || residue -> NativeRootMethodOutcome.DETECTED
        snapshot.available -> NativeRootMethodOutcome.CLEAN
        else -> NativeRootMethodOutcome.SUPPORT
    }
    return NativeRootMethodResult(
        method = NativeRootMethod.SELF_PROCESS_IOC, summary = summary, outcome = outcome, detail = detail,
        copy = NativeRootMethodCopy(
            summary = copySummary,
            detail = DomainCopyText.Message(
                NativeRootCopyId.M_SELF_IOC_DETAIL,
                DomainCopyArg.Nested(contextSuffix),
                DomainCopyArg.Literal(snapshot.selfKsuDriverFdCount.toString()),
                DomainCopyArg.Literal(snapshot.selfKsuFdwrapperFdCount.toString()),
            ),
        ),
    )
}
