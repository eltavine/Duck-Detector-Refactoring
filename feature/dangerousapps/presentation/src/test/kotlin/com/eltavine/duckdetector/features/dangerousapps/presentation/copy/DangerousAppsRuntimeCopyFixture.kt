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

import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsIssue
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaAndroid17PermissionDisabledDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaAppendedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBroadcastCompletionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBroadcastInitialFailureDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBroadcastMismatchDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCallOutcome
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCallerOutsideRangeDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaExceptionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaInputMethodDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaNativeSeccompUnavailableDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaOutcomeCount
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlBusyDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlDeadlineDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPermissionSemanticsRequiredDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompChildEndedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompInstallRefusedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompInstallReturnedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompPhaseDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompQueryIncompleteDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompQueryOutcome
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompUidEvidence
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaTargetScopeDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidCorrelationDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionEvidence
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionUnavailableDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionVisibilityDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidTaskNativeStatusDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidTaskVisibilityPermissionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUnsupportedApiDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidVisibilityDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcDetailKind
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import com.eltavine.duckdetector.features.dangerousapps.domain.thanoxIpcReport

internal fun runtimeIssueDetails(): List<DangerousAppsIssue> = listOf(
    DangerousAppsIssue.ScanFailed,
    DangerousAppsIssue.VisibilityRestricted,
    DangerousAppsIssue.LowVisibleInventory(visibleCount = 7),
    DangerousAppsIssue.SharedStorageDenied,
    DangerousAppsIssue.NativeStatUnavailable,
    DangerousAppsIssue.InventorySelfAbsent,
    DangerousAppsIssue.PackageManagerUnavailable(detail = "SecurityException: raw detail"),
)

internal fun runtimeThanoxReports(): List<DangerousAppsReport> = ThanoxIpcDetailKind.entries.map { kind ->
    readyReport(
        thanox = thanoxIpcReport(
            state = ThanoxIpcState.INCONCLUSIVE,
            detailKind = kind,
            observedDescriptor = "vendor.example.IThanoxService",
        ),
    )
}

internal fun runtimeBehaviorDetails(): List<HmaBehaviorDetail> = listOf(
    HmaUnsupportedApiDetail(api = 23),
    HmaTargetScopeDetail(api = 23, evaluated = 1, total = 3),
    HmaAppendedDetail(
        first = HmaCallerOutsideRangeDetail,
        second = HmaUidTaskVisibilityPermissionDetail,
    ),
    HmaNativeSeccompUnavailableDetail(failure = "native failure"),
    HmaUidTaskNativeStatusDetail(status = 1, error = 2, failure = "native detail"),
    HmaUidPermissionVisibilityDetail,
    HmaAndroid17PermissionDisabledDetail(sdkFull = 10000),
    HmaPermissionSemanticsRequiredDetail,
    HmaUidPermissionUnavailableDetail(detail = "probe detail"),
    HmaBroadcastInitialFailureDetail(controlDetail = "control detail"),
    broadcastCompletion(budgetExpired = true, failedControls = listOf("controlA", "controlB")),
    broadcastCompletion(budgetExpired = false, failedControls = emptyList()),
    broadcastMismatch(failedControls = listOf("controlA")),
    broadcastMismatch(failedControls = emptyList()),
    HmaInputMethodDetail.Restricted,
    HmaInputMethodDetail.VisibilityUnknown,
    HmaInputMethodDetail.NotCollected,
    HmaInputMethodDetail.ComparisonUnavailable(failureDetail = "ime failure"),
    HmaInputMethodDetail.NoSelection,
    HmaInputMethodDetail.RegistryNotCollected,
    HmaInputMethodDetail.SelectedNotRegistered(componentName = "com.example.ime/.Service"),
    HmaInputMethodDetail.RegisteredAndVisible(componentName = "com.example.ime/.Service"),
    HmaInputMethodDetail.QueryDenied,
    HmaInputMethodDetail.QueryIncomplete(outcome = HmaCallOutcome.SECURITY_EXCEPTION),
    HmaInputMethodDetail.QueryIncomplete(outcome = null),
    HmaInputMethodDetail.ChangedOrUnconfirmed,
    HmaInputMethodDetail.RecheckNotCollected,
    HmaInputMethodDetail.PackageNoLongerRegistered,
    HmaInputMethodDetail.RemainsRegisteredMissingPackage(
        componentName = "com.example.ime/.Service",
        packageName = "com.example.ime",
    ),
    uidVisibility(queryFailureState = HmaCheckState.INCONSISTENT, queryFailureDetail = "uid failure"),
    uidVisibility(queryFailureState = null, queryFailureDetail = "uid failure"),
    uidPermission(findings = listOf(HmaUidPermissionEvidence(10043, listOf("p1", "p2")))),
    uidPermission(findings = emptyList()),
    HmaUidCorrelationDetail(sharedUids = listOf(10001, 10002)),
    seccomp(HmaSeccompUidEvidence.NONE, queried = 2, notified = 2, selfNotified = true, major = 6),
    seccomp(HmaSeccompUidEvidence.NONE, queried = 2, notified = 1, selfNotified = false, major = 6),
    seccomp(HmaSeccompUidEvidence.FOREIGN_LISTENER, major = 6),
    seccomp(HmaSeccompUidEvidence.FOREIGN_LISTENER, major = 4),
    seccomp(HmaSeccompUidEvidence.SUPPRESSED_QUERIES, queried = 5, notified = 2, major = 6),
    seccomp(HmaSeccompUidEvidence.TRAPPED_QUERY, major = 6),
    seccomp(HmaSeccompUidEvidence.TRAPPED_INSTALL, major = 6),
    seccomp(HmaSeccompUidEvidence.UNSUPPORTED, major = 6),
    seccomp(HmaSeccompUidEvidence.RESTRICTED, major = 6),
    seccomp(HmaSeccompUidEvidence.FAILED, major = 6),
    seccomp(HmaSeccompUidEvidence.INCOMPLETE, major = 6),
    HmaPackageControlDetail.StrictModeNotApplicable,
    HmaPackageControlDetail.StrictModeNoEligible,
    HmaPackageControlDetail.StrictModeObserved(evaluated = 2, hints = 1, hintedQueries = 3),
    HmaPackageControlDetail.PackageReplies(replies = listOf("pkg.a", "pkg.b")),
    HmaPackageControlDetail.PackageReplies(replies = emptyList()),
    HmaExceptionDetail.ControlOutcomes(HmaCallOutcome.SECURITY_EXCEPTION, HmaCallOutcome.RETURNED),
    HmaExceptionDetail.ControlOutcomes(HmaCallOutcome.SECURITY_EXCEPTION, HmaCallOutcome.NAME_NOT_FOUND),
    HmaExceptionDetail.ControlOutcomes(HmaCallOutcome.SECURITY_EXCEPTION, HmaCallOutcome.FAILED),
    HmaExceptionDetail.ControlOutcomes(HmaCallOutcome.SECURITY_EXCEPTION, HmaCallOutcome.UNAVAILABLE),
    HmaExceptionDetail.Mismatch(
        checked = 2,
        mismatches = 1,
        outcomes = listOf(
            HmaOutcomeCount(HmaCallOutcome.SECURITY_EXCEPTION, 1),
            HmaOutcomeCount(HmaCallOutcome.RETURNED, 0),
        ),
    ),
    HmaExceptionDetail.Mismatch(checked = 0, mismatches = 0, outcomes = emptyList()),
    HmaPackageControlBusyDetail,
    HmaPackageControlDeadlineDetail,
    seccomp(
        HmaSeccompUidEvidence.UNSUPPORTED,
        major = 6,
        phaseDetail = HmaSeccompInstallReturnedDetail(errno = 22, errnoName = "EINVAL"),
    ),
    seccomp(
        HmaSeccompUidEvidence.RESTRICTED,
        major = 6,
        phaseDetail = HmaSeccompInstallRefusedDetail(errno = 1, errnoName = "EPERM"),
    ),
    seccomp(
        HmaSeccompUidEvidence.FAILED,
        major = 6,
        phaseDetail = HmaSeccompChildEndedDetail(error = 9),
    ),
    *HmaSeccompQueryOutcome.entries.map { outcome ->
        seccomp(
            HmaSeccompUidEvidence.INCOMPLETE,
            major = 6,
            phaseDetail = HmaSeccompQueryIncompleteDetail(
                outcome = outcome,
                error = 7,
                notified = 1,
                coordinatorError = 8,
            ),
        )
    }.toTypedArray(),
)

internal fun runtimeCopyReports(): List<DangerousAppsReport> {
    val issues = runtimeIssueDetails()
    val behavior = runtimeBehaviorDetails().mapIndexed { index, detail ->
        check(
            kind = HmaCheckKind.entries[index % HmaCheckKind.entries.size],
            state = HmaCheckState.INCONCLUSIVE,
            detail = detail.english(),
            explanation = detail,
        )
    }
    return listOf(
        readyReport(
            issues = issues.map { it.english() },
            issueDetails = issues,
            behavior = behavior,
        ),
    ) + runtimeThanoxReports()
}

private fun broadcastCompletion(
    budgetExpired: Boolean,
    failedControls: List<String>,
): HmaBroadcastCompletionDetail = HmaBroadcastCompletionDetail(
    observed = 2,
    expected = 4,
    controlled = 3,
    timeouts = 1,
    denials = 1,
    failures = 2,
    budgetExpired = budgetExpired,
    failedControls = failedControls,
    timedOutTargets = 1,

)

private fun broadcastMismatch(failedControls: List<String>): HmaBroadcastMismatchDetail =
    HmaBroadcastMismatchDetail(
        observed = 2,
        expected = 4,
        controlled = 3,
        timeouts = 1,
        denials = 1,
        failures = 2,
        budgetExpired = false,
        failedControls = failedControls,
        mismatchCount = 2,
    )

private fun uidVisibility(
    queryFailureState: HmaCheckState?,
    queryFailureDetail: String,
): HmaUidVisibilityDetail = HmaUidVisibilityDetail(
    checked = 12,
    taskUidCount = 3,
    unassociatedCount = 1,
    firstUid = 10042,
    callerWasQueried = true,
    controlsPassed = false,
    verificationFailed = true,
    verificationLimitReached = false,
    queryFailureState = queryFailureState,
    queryFailureDetail = queryFailureDetail,
)

private fun uidPermission(findings: List<HmaUidPermissionEvidence>): HmaUidPermissionDetail =
    HmaUidPermissionDetail(
        checked = 12,
        firstUid = 10042,
        controlsPassed = true,
        findings = findings,
        permissions = listOf("android.permission.P1", "android.permission.P2"),
        unstableCandidates = 2,
        candidateLimitReached = false,
        failureState = HmaCheckState.PERMISSION_LIMITED,
        failureDetail = "permission failure",
    )

private fun seccomp(
    evidence: HmaSeccompUidEvidence,
    major: Int,
    queried: Int = 4,
    notified: Int = 3,
    selfNotified: Boolean = true,
    phaseDetail: HmaSeccompPhaseDetail? = null,
): HmaSeccompDetail = HmaSeccompDetail(
    evidence = evidence,
    kernelMajor = major,
    kernelMinor = 6,
    queried = queried,
    notified = notified,
    firstSuppressed = 10041,
    lastSuppressed = 10044,
    selfNotified = selfNotified,
    detail = phaseDetail?.english() ?: "native detail",
    phaseDetail = phaseDetail,
)
