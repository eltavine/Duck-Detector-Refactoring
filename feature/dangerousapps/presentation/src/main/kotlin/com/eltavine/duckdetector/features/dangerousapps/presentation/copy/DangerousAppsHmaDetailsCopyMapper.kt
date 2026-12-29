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

package com.eltavine.duckdetector.features.dangerousapps.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaExceptionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaOutcomeCount
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompChildEndedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompInstallRefusedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompInstallReturnedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompPhaseDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompQueryIncompleteDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompQueryOutcome
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompUidEvidence
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidCorrelationDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionEvidence
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidVisibilityDetail

internal fun HmaUidVisibilityDetail.uidVisibilityCopyText(): UiText = message(
    DangerousAppsCopyKey.HMA_UID_VISIBILITY_DETAIL,
    count(checked),
    rawArg(taskUidCount.toString()),
    rawArg(unassociatedCount.toString()),
    rawArg(firstUid.toString()),
    nested(localizedBoolean(callerWasQueried)),
    nested(localizedBoolean(controlsPassed)),
    nested(localizedBoolean(verificationFailed)),
    nested(localizedBoolean(verificationLimitReached)),
    nested(checkStateCopyText(queryFailureState)),
    rawArg(queryFailureDetail),
)

internal fun HmaUidPermissionDetail.uidPermissionCopyText(): UiText = message(
    DangerousAppsCopyKey.HMA_UID_PERMISSION_DETAIL,
    count(checked),
    rawArg(firstUid.toString()),
    nested(localizedBoolean(controlsPassed)),
    count(findings.size),
    count(unstableCandidates),
    nested(localizedBoolean(candidateLimitReached)),
    nested(joinLocalizedRaw(permissions)),
    nested(permissionFindingsCopyText(findings)),
    nested(checkStateCopyText(failureState)),
    rawArg(failureDetail),
)

internal fun HmaUidCorrelationDetail.uidCorrelationCopyText(): UiText = message(
    DangerousAppsCopyKey.HMA_UID_CORRELATION_DETAIL,
    nested(joinLocalizedUids(sharedUids)),
)

internal fun HmaSeccompDetail.seccompCopyText(): UiText = when (evidence) {
    HmaSeccompUidEvidence.NONE -> if (!consistentClaim) {
        message(
            DangerousAppsCopyKey.HMA_SECCOMP_CLAIM_UNVERIFIED,
            rawArg(queried.toString()),
            rawArg(notified.toString()),
            nested(localizedBoolean(selfNotified)),
            rawArg(kernelMajor.toString()),
            rawArg(kernelMinor.toString()),
        )
    } else {
        message(
            DangerousAppsCopyKey.HMA_SECCOMP_NO_SUPPRESSION,
            rawArg(queried.toString()),
            rawArg(kernelMajor.toString()),
            rawArg(kernelMinor.toString()),
        )
    }
    HmaSeccompUidEvidence.FOREIGN_LISTENER -> message(
        if (kernelMajor >= 5) {
            DangerousAppsCopyKey.HMA_SECCOMP_FOREIGN_LISTENER
        } else {
            DangerousAppsCopyKey.HMA_SECCOMP_FOREIGN_LISTENER_OLD_KERNEL
        },
        rawArg(kernelMajor.toString()),
        rawArg(kernelMinor.toString()),
    )
    HmaSeccompUidEvidence.SUPPRESSED_QUERIES -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_SUPPRESSED_QUERIES,
        rawArg((queried - notified).coerceAtLeast(0).toString()),
        rawArg(queried.toString()),
        rawArg(firstSuppressed.toString()),
        rawArg(lastSuppressed.toString()),
        rawArg(kernelMajor.toString()),
        rawArg(kernelMinor.toString()),
    )
    HmaSeccompUidEvidence.TRAPPED_QUERY -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_TRAPPED_QUERY,
        rawArg(kernelMajor.toString()),
        rawArg(kernelMinor.toString()),
    )
    HmaSeccompUidEvidence.TRAPPED_INSTALL -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_TRAPPED_INSTALL,
        rawArg(kernelMajor.toString()),
        rawArg(kernelMinor.toString()),
    )
    HmaSeccompUidEvidence.UNSUPPORTED -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_UNSUPPORTED,
        phaseDetail?.let { nested(it.phaseCopyText()) } ?: rawArg(detail),
        rawArg(kernelMajor.toString()),
        rawArg(kernelMinor.toString()),
    )
    HmaSeccompUidEvidence.RESTRICTED -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_RESTRICTED,
        phaseDetail?.let { nested(it.phaseCopyText()) } ?: rawArg(detail),
        rawArg(kernelMajor.toString()),
        rawArg(kernelMinor.toString()),
    )
    HmaSeccompUidEvidence.FAILED -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_FAILED,
        phaseDetail?.let { nested(it.phaseCopyText()) } ?: rawArg(detail),
        rawArg(kernelMajor.toString()),
        rawArg(kernelMinor.toString()),
    )
    HmaSeccompUidEvidence.INCOMPLETE -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_INCOMPLETE,
        phaseDetail?.let { nested(it.phaseCopyText()) } ?: rawArg(detail),
        rawArg(kernelMajor.toString()),
        rawArg(kernelMinor.toString()),
    )
}

private fun HmaSeccompPhaseDetail.phaseCopyText(): UiText = when (this) {
    is HmaSeccompInstallReturnedDetail -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_PHASE_INSTALL_RETURNED,
        rawArg(errno.toString()),
        rawArg(errnoName),
    )
    is HmaSeccompInstallRefusedDetail -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_PHASE_INSTALL_REFUSED,
        rawArg(errno.toString()),
        rawArg(errnoName),
    )
    is HmaSeccompChildEndedDetail -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_PHASE_CHILD_ENDED,
        rawArg(error.toString()),
    )
    is HmaSeccompQueryIncompleteDetail -> message(
        DangerousAppsCopyKey.HMA_SECCOMP_PHASE_QUERY_INCOMPLETE,
        nested(outcome.copyText()),
        rawArg(error.toString()),
        rawArg(notified.toString()),
        rawArg(coordinatorError.toString()),
    )
}

private fun HmaSeccompQueryOutcome.copyText(): UiText = message(
    when (this) {
        HmaSeccompQueryOutcome.COMPLETED -> DangerousAppsCopyKey.HMA_SECCOMP_QUERY_COMPLETED
        HmaSeccompQueryOutcome.TRAPPED -> DangerousAppsCopyKey.HMA_SECCOMP_QUERY_TRAPPED
        HmaSeccompQueryOutcome.SIGNALED -> DangerousAppsCopyKey.HMA_SECCOMP_QUERY_SIGNALED
        HmaSeccompQueryOutcome.TIMEOUT -> DangerousAppsCopyKey.HMA_SECCOMP_QUERY_TIMEOUT
        HmaSeccompQueryOutcome.FAILURE -> DangerousAppsCopyKey.HMA_SECCOMP_QUERY_FAILURE
        HmaSeccompQueryOutcome.NOT_RUN -> DangerousAppsCopyKey.HMA_SECCOMP_QUERY_NOT_RUN
        HmaSeccompQueryOutcome.UNKNOWN -> DangerousAppsCopyKey.HMA_SECCOMP_QUERY_UNKNOWN
    },
)

internal fun HmaPackageControlDetail.packageControlCopyText(): UiText = when (this) {
    HmaPackageControlDetail.StrictModeNotApplicable ->
        message(DangerousAppsCopyKey.HMA_CONTROL_STRICT_MODE_NOT_APPLICABLE)
    HmaPackageControlDetail.StrictModeNoEligible ->
        message(DangerousAppsCopyKey.HMA_CONTROL_STRICT_MODE_NO_ELIGIBLE)
    is HmaPackageControlDetail.StrictModeObserved -> message(
        DangerousAppsCopyKey.HMA_CONTROL_STRICT_MODE_OBSERVED,
        count(evaluated),
        count(hints),
        count(hintedQueries),
    )
    is HmaPackageControlDetail.PackageReplies -> message(
        DangerousAppsCopyKey.HMA_CONTROL_PACKAGE_REPLIES,
        nested(joinLocalizedRaw(replies)),
    )
}

internal fun HmaExceptionDetail.exceptionCopyText(): UiText = when (this) {
    is HmaExceptionDetail.ControlOutcomes -> message(
        DangerousAppsCopyKey.HMA_EXCEPTION_CONTROL_OUTCOMES,
        nested(localizedCallOutcome(before)),
        nested(localizedCallOutcome(after)),
    )
    is HmaExceptionDetail.Mismatch -> message(
        DangerousAppsCopyKey.HMA_EXCEPTION_MISMATCH,
        count(checked),
        count(mismatches),
        nested(outcomeCountsCopyText(outcomes)),
    )
}

private fun checkStateCopyText(state: HmaCheckState?): UiText = state?.let { message(it.copyKey()) }
    ?: message(DangerousAppsCopyKey.HMA_VALUE_NONE)

private fun permissionFindingsCopyText(
    findings: List<HmaUidPermissionEvidence>,
): UiText = if (findings.isEmpty()) {
    message(DangerousAppsCopyKey.HMA_VALUE_NONE)
} else {
    joinCopy(
        findings.map { finding ->
            message(
                DangerousAppsCopyKey.HMA_UID_PERMISSION_FINDING,
                rawArg(finding.uid.toString()),
                nested(joinLocalizedRaw(finding.permissions)),
            )
        },
    )
}

private fun outcomeCountsCopyText(outcomes: List<HmaOutcomeCount>): UiText =
    if (outcomes.isEmpty()) {
        message(DangerousAppsCopyKey.HMA_VALUE_NONE)
    } else {
        joinCopy(
            outcomes.map { item ->
                message(
                    DangerousAppsCopyKey.HMA_EXCEPTION_OUTCOME_COUNT,
                    nested(localizedCallOutcome(item.outcome)),
                    count(item.count),
                )
            },
        )
    }
