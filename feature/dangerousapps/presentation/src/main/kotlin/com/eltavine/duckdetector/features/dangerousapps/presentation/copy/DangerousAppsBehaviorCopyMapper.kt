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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaAndroid17PermissionDisabledDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaAppendedDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBroadcastCompletionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBroadcastInitialFailureDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBroadcastMismatchDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCallerOutsideRangeDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaExceptionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaInputMethodDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaNativeSeccompUnavailableDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlBusyDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPackageControlDeadlineDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPermissionSemanticsRequiredDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaPlatformFailureDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaSeccompDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaTargetScopeDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidCorrelationDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionUnavailableDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidPermissionVisibilityDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidTaskNativeStatusDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidTaskVisibilityPermissionDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUidVisibilityDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaUnsupportedApiDetail

/** Maps fixed behavior-check prose to typed copy; exception and platform details stay literal args. */
internal fun HmaBehaviorDetail.copyText(): UiText = when (this) {
    is HmaUnsupportedApiDetail -> message(
        DangerousAppsCopyKey.HMA_BEHAVIOR_UNSUPPORTED_API,
        rawArg(api.toString()),
    )
    is HmaTargetScopeDetail -> message(
        DangerousAppsCopyKey.HMA_BEHAVIOR_TARGET_SCOPE,
        count(evaluated),
        count(total),
        rawArg(api.toString()),
    )
    is HmaAppendedDetail -> message(
        DangerousAppsCopyKey.HMA_BEHAVIOR_APPENDED,
        nested(first.copyText()),
        nested(second.copyText()),
    )
    is HmaCallerOutsideRangeDetail -> message(DangerousAppsCopyKey.HMA_PROBE_CALLER_OUTSIDE_RANGE)
    is HmaNativeSeccompUnavailableDetail -> message(
        DangerousAppsCopyKey.HMA_PROBE_NATIVE_SECCOMP_UNAVAILABLE,
        rawArg(failure),
    )
    is HmaUidTaskVisibilityPermissionDetail ->
        message(DangerousAppsCopyKey.HMA_PROBE_UID_TASK_VISIBILITY_PERMISSION)
    is HmaUidTaskNativeStatusDetail -> message(
        DangerousAppsCopyKey.HMA_PROBE_UID_TASK_NATIVE_STATUS,
        rawArg(status.toString()),
        rawArg(error.toString()),
        rawArg(failure),
    )
    is HmaUidPermissionVisibilityDetail ->
        message(DangerousAppsCopyKey.HMA_PROBE_UID_PERMISSION_VISIBILITY)
    is HmaAndroid17PermissionDisabledDetail -> message(
        DangerousAppsCopyKey.HMA_PROBE_ANDROID17_PERMISSION_DISABLED,
        rawArg(sdkFull.toString()),
    )
    is HmaPermissionSemanticsRequiredDetail ->
        message(DangerousAppsCopyKey.HMA_PROBE_PERMISSION_SEMANTICS_REQUIRED)
    is HmaUidPermissionUnavailableDetail -> message(
        DangerousAppsCopyKey.HMA_PROBE_UID_PERMISSION_UNAVAILABLE,
        rawArg(detail),
    )
    is HmaPackageControlBusyDetail ->
        message(DangerousAppsCopyKey.HMA_BEHAVIOR_PACKAGE_CONTROL_BUSY)
    is HmaPackageControlDeadlineDetail ->
        message(DangerousAppsCopyKey.HMA_BEHAVIOR_PACKAGE_CONTROL_DEADLINE)
    is HmaPlatformFailureDetail -> raw(name)
    is HmaBroadcastInitialFailureDetail -> message(
        DangerousAppsCopyKey.HMA_BROADCAST_INITIAL_FAILURE,
        rawArg(controlDetail),
    )
    is HmaBroadcastCompletionDetail -> completionCopyText()
    is HmaBroadcastMismatchDetail -> mismatchCopyText()
    is HmaInputMethodDetail.Restricted -> message(DangerousAppsCopyKey.HMA_IME_RESTRICTED)
    is HmaInputMethodDetail.VisibilityUnknown ->
        message(DangerousAppsCopyKey.HMA_IME_VISIBILITY_UNKNOWN)
    is HmaInputMethodDetail.NotCollected -> message(DangerousAppsCopyKey.HMA_IME_NOT_COLLECTED)
    is HmaInputMethodDetail.ComparisonUnavailable -> message(
        DangerousAppsCopyKey.HMA_IME_COMPARISON_UNAVAILABLE,
        rawArg(failureDetail),
    )
    is HmaInputMethodDetail.NoSelection -> message(DangerousAppsCopyKey.HMA_IME_NO_SELECTION)
    is HmaInputMethodDetail.RegistryNotCollected ->
        message(DangerousAppsCopyKey.HMA_IME_REGISTRY_NOT_COLLECTED)
    is HmaInputMethodDetail.SelectedNotRegistered -> message(
        DangerousAppsCopyKey.HMA_IME_SELECTED_NOT_REGISTERED,
        rawArg(componentName),
    )
    is HmaInputMethodDetail.RegisteredAndVisible -> message(
        DangerousAppsCopyKey.HMA_IME_REGISTERED_AND_VISIBLE,
        rawArg(componentName),
    )
    is HmaInputMethodDetail.QueryDenied -> message(DangerousAppsCopyKey.HMA_IME_QUERY_DENIED)
    is HmaInputMethodDetail.QueryIncomplete -> message(
        DangerousAppsCopyKey.HMA_IME_QUERY_INCOMPLETE,
        nested(
            outcome?.let(::localizedCallOutcome)
                ?: message(DangerousAppsCopyKey.HMA_VALUE_NOT_COLLECTED),
        ),
    )
    is HmaInputMethodDetail.ChangedOrUnconfirmed ->
        message(DangerousAppsCopyKey.HMA_IME_CHANGED_OR_UNCONFIRMED)
    is HmaInputMethodDetail.RecheckNotCollected ->
        message(DangerousAppsCopyKey.HMA_IME_RECHECK_NOT_COLLECTED)
    is HmaInputMethodDetail.PackageNoLongerRegistered ->
        message(DangerousAppsCopyKey.HMA_IME_PACKAGE_NO_LONGER_REGISTERED)
    is HmaInputMethodDetail.RemainsRegisteredMissingPackage -> message(
        DangerousAppsCopyKey.HMA_IME_REMAINS_REGISTERED_MISSING_PACKAGE,
        rawArg(componentName),
        rawArg(packageName),
    )
    is HmaUidVisibilityDetail -> uidVisibilityCopyText()
    is HmaUidPermissionDetail -> uidPermissionCopyText()
    is HmaUidCorrelationDetail -> uidCorrelationCopyText()
    is HmaSeccompDetail -> seccompCopyText()
    is HmaPackageControlDetail -> packageControlCopyText()
    is HmaExceptionDetail -> exceptionCopyText()
}

private fun HmaBroadcastCompletionDetail.completionCopyText(): UiText {
    val args = broadcastArgs(observed, expected, controlled, timeouts, denials, failures, budgetExpired, failedControls) +
        count(timedOutTargets)
    return message(DangerousAppsCopyKey.HMA_BROADCAST_COMPLETION, *args)
}

private fun HmaBroadcastMismatchDetail.mismatchCopyText(): UiText {
    val args = broadcastArgs(observed, expected, controlled, timeouts, denials, failures, budgetExpired, failedControls) +
        count(mismatchCount)
    return message(DangerousAppsCopyKey.HMA_BROADCAST_MISMATCH, *args)
}

private fun broadcastArgs(
    observed: Int,
    expected: Int,
    controlled: Int,
    timeouts: Int,
    denials: Int,
    failures: Int,
    budgetExpired: Boolean,
    failedControls: List<String>,
): Array<TextArg> = arrayOf(
    count(observed),
    count(expected),
    count(controlled),
    count(timeouts),
    count(denials),
    count(failures),
    nested(localizedBoolean(budgetExpired)),
    nested(joinLocalizedRaw(failedControls)),
)
