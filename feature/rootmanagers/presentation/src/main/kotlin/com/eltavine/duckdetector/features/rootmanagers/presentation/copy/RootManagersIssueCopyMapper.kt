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

package com.eltavine.duckdetector.features.rootmanagers.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersIssue
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport

/** Typed copy for issue descriptors; technical text captured in [RootManagersIssue.Raw] stays literal. */
internal class RootManagersIssueCopyMapper {
    fun first(report: RootManagersReport): UiText? = report.typedIssues.firstOrNull()?.let(::text)

    fun detail(report: RootManagersReport): UiText {
        val typed = report.typedIssues
        return if (typed.all { it is RootManagersIssue.Raw }) {
            UiText.Literal(typed.joinToString(separator = "\n") { issue -> (issue as RootManagersIssue.Raw).text })
        } else {
            joinCopyLines(typed.map(::text))
        }
    }

    fun text(issue: RootManagersIssue): UiText = when (issue) {
        RootManagersIssue.LauncherServiceUnavailable -> message(
            RootManagersCopyKey.ISSUE_LAUNCHER_SERVICE_UNAVAILABLE,
        )
        is RootManagersIssue.ProfileListDenied -> message(
            RootManagersCopyKey.ISSUE_PROFILE_LIST_DENIED,
            TextArg.Literal(issue.detail),
        )
        RootManagersIssue.NoAccessibleProfiles -> message(RootManagersCopyKey.ISSUE_NO_ACCESSIBLE_PROFILES)
        RootManagersIssue.NoAccessibleProfileWithLauncherActivity -> message(
            RootManagersCopyKey.ISSUE_NO_PROFILE_WITH_LAUNCHER_ACTIVITY,
        )
        is RootManagersIssue.ProfileDenied -> message(
            RootManagersCopyKey.ISSUE_PROFILE_DENIED,
            countArg(issue.profileUserId),
            TextArg.Literal(issue.detail),
        )
        is RootManagersIssue.ProfileWithoutLauncherActivity -> message(
            RootManagersCopyKey.ISSUE_PROFILE_NO_LAUNCHER_ACTIVITY,
            countArg(issue.profileUserId),
        )
        is RootManagersIssue.PackageSweepUnavailable -> message(
            RootManagersCopyKey.ISSUE_PACKAGE_SWEEP_UNAVAILABLE,
            TextArg.Literal(issue.detail),
        )
        RootManagersIssue.ZygotePreloadFieldUnavailable -> message(
            RootManagersCopyKey.ISSUE_ZYGOTE_PRELOAD_FIELD_UNAVAILABLE,
        )
        is RootManagersIssue.CertificateReadFailures -> message(
            RootManagersCopyKey.ISSUE_CERTIFICATES_MISSING,
            countArg(issue.count),
        )
        is RootManagersIssue.PayloadDirectoryFailures -> message(
            RootManagersCopyKey.ISSUE_PAYLOAD_DIRECTORIES_UNREADABLE,
            countArg(issue.count),
        )
        is RootManagersIssue.Raw -> UiText.Literal(issue.text)
    }
}
