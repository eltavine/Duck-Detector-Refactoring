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

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.DomainVerdict

fun NativeRootReport.toPackedDomainVerdict(): Int = when (stage) {
    NativeRootStage.LOADING -> DomainVerdict.SUPPORT
    NativeRootStage.FAILED -> DomainVerdict.ERROR
    NativeRootStage.READY -> when {
        hasDangerFindings -> DomainVerdict.DANGER
        hasWarningFindings -> DomainVerdict.WARNING
        !nativeAvailable -> DomainVerdict.SUPPORT
        hasReducedCoverage() -> DomainVerdict.SUPPORT
        else -> DomainVerdict.ALL_CLEAR
    }
}

fun NativeRootReport.toDetectorStatus(): DetectorStatus = DomainVerdict.toStatus(toPackedDomainVerdict())

// Distinguish core availability for the detailed summary; the overall verdict
// still includes all applicable methods, with positive findings taking priority.
fun NativeRootReport.hasCoreReducedCoverage(): Boolean =
    ksuSupercallBlocked || !ksuSupercallAttempted ||
        findings.any { it.label == "RTM_GETLINK send coverage limited" } ||
        hasRuntimeReducedCoverage()

private val identityAndPolicyChecks = setOf(
    NativeRootMethod.SELF_UIDS, NativeRootMethod.SOCK_DIAG,
    NativeRootMethod.PRIVILEGED_IDENTITY, NativeRootMethod.PAGE_PAIR,
)

fun NativeRootReport.hasReducedCoverage(): Boolean {
    return hasCoreReducedCoverage() ||
        methods.any { it.outcome == NativeRootMethodOutcome.SUPPORT && it.method in identityAndPolicyChecks } ||
        wrapperLeak.reducesCoverage() || srcuTiming.reducesCoverage() ||
        kernelSuTiming.verdict == KernelSuTimingVerdict.INCONCLUSIVE ||
        kernelSuSyscallTiming.state ==
            KernelSuSyscallTimingState.UNAVAILABLE ||
        kernelSuSyscallTiming.state ==
            KernelSuSyscallTimingState.INCONCLUSIVE ||
        findings.any { it.label in setOf("NativeTest APatch timing", "NativeTest APatch mincore") && it.value == "Unavailable" } ||
        findings.any { it.id == "legacy_pty_binder" && it.value == "Unavailable" } ||
        findings.any { it.label == "Procfs child atime observation" && it.value == "Unavailable" } ||
        findings.any { it.label == "statx/fstatat latency unavailable" && it.value in setOf("Unavailable", "Inconclusive") }
}

// The timing experiment is opt-in. An Android or kernel it never applies to is not a gap in this
// detector's coverage, so only an applicable run that failed or stayed inconclusive counts.
private fun SrcuTimingObservation.reducesCoverage(): Boolean = when (collection) {
    SrcuTimingCollection.NOT_REQUESTED,
    SrcuTimingCollection.UNSUPPORTED_ANDROID,
    SrcuTimingCollection.UNSUPPORTED_KERNEL -> false
    else -> analysis.verdict == SrcuTimingVerdict.NOT_EVALUATED ||
        analysis.verdict == SrcuTimingVerdict.INCONCLUSIVE
}

fun NativeRootReport.hasRuntimeReducedCoverage(): Boolean {
    return !cgroupAvailable ||
            pathDeniedCount > 0 ||
            !isolatedMountProbeAvailable ||
            ksuManagerVisibilityRestricted ||
            ksuManagerVisibilityUnknown
}

private fun KernelSuWrapperLeakObservation.reducesCoverage(): Boolean = when (collection) {
    WrapperLeakCollection.NOT_REQUESTED, WrapperLeakCollection.NO_CANDIDATE -> false
    else -> verdict == WrapperLeakVerdict.NOT_EVALUATED || verdict == WrapperLeakVerdict.INCONCLUSIVE
}
