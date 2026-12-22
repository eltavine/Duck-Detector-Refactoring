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
import com.eltavine.duckdetector.core.evidence.InfoKind

fun NativeRootReport.toDetectorStatus(): DetectorStatus {
    return when (stage) {
        NativeRootStage.LOADING -> DetectorStatus.info(InfoKind.SUPPORT)
        NativeRootStage.FAILED -> DetectorStatus.info(InfoKind.ERROR)
        NativeRootStage.READY -> when {
            hasDangerFindings -> DetectorStatus.danger()
            hasWarningFindings -> DetectorStatus.warning()
            !nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
            hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
    }
}

/** Primitive verdict code (`1..5`) computed directly from domain fields without `DetectorStatus`. */
fun NativeRootReport.toPackedDomainVerdict(): Int = when (stage) {
    NativeRootStage.LOADING -> 1
    NativeRootStage.FAILED -> 2
    NativeRootStage.READY -> when {
        hasDangerFindings -> 5
        hasWarningFindings -> 4
        !nativeAvailable -> 1
        hasReducedCoverage() -> 1
        else -> 3
    }
}

// Distinguish core availability for the detailed summary; the overall verdict
// still includes all applicable methods, with positive findings taking priority.
fun NativeRootReport.hasCoreReducedCoverage(): Boolean =
    ksuSupercallBlocked || !ksuSupercallAttempted ||
        findings.any { it.label == "RTM_GETLINK send coverage limited" } ||
        hasRuntimeReducedCoverage()

fun NativeRootReport.hasReducedCoverage(): Boolean {
    return hasCoreReducedCoverage() ||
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
