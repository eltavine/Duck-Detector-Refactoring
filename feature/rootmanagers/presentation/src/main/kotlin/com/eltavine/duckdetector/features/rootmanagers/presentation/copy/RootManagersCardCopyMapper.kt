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

import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.rootmanagers.domain.ProfileScanState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersOutcome
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport
import com.eltavine.duckdetector.features.rootmanagers.domain.outcome
import com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersCardCopy
import com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersSectionsCopy

/**
 * Builds every visible Root Managers message from typed report values. No Android type or
 * canonical English text participates in wording selection.
 */
internal class RootManagersCardCopyMapper {
    private val rows = RootManagersRowsCopyMapper()
    private val overview = RootManagersOverviewCopyMapper(rows)
    private val issueCopy = RootManagersIssueCopyMapper()

    fun map(report: RootManagersReport): RootManagersCardCopy {
        val outcome = report.outcome()
        return RootManagersCardCopy(
            title = message(RootManagersCopyKey.TITLE),
            subtitle = subtitle(report, outcome),
            verdict = verdict(outcome),
            summary = summary(report, outcome),
            entryRows = report.entries.map(rows::entryRow),
            profileRows = report.profileScans.map { scan ->
                rows.profileRow(scan, report.entries.filter { it.profileUserId == scan.profileUserId })
            },
            scanRows = rows.scanRows(report),
            headerFacts = overview.headerFacts(report),
            impactRows = overview.impactRows(report),
            methodRows = overview.methodRows(report),
            sections = RootManagersSectionsCopy(
                matches = message(RootManagersCopyKey.SECTION_MATCHES),
                profiles = message(RootManagersCopyKey.SECTION_PROFILES),
                impact = message(RootManagersCopyKey.SECTION_IMPACT),
                methods = message(RootManagersCopyKey.SECTION_METHODS),
                scan = message(RootManagersCopyKey.SECTION_SCAN),
            ),
        )
    }

    private fun subtitle(report: RootManagersReport, outcome: RootManagersOutcome): UiText = when (outcome) {
        RootManagersOutcome.SCANNING, RootManagersOutcome.FAILED ->
            message(RootManagersCopyKey.SUBTITLE_PENDING)
        else -> message(
            RootManagersCopyKey.SUBTITLE_READY,
            countArg(report.entries.size),
            countArg(report.appsChecked),
            countArg(report.profilesSearched),
        )
    }

    private fun verdict(outcome: RootManagersOutcome): UiText = message(
        when (outcome) {
            RootManagersOutcome.SCANNING -> RootManagersCopyKey.VERDICT_SCANNING
            RootManagersOutcome.FAILED -> RootManagersCopyKey.VERDICT_FAILED
            RootManagersOutcome.CONCEALED_MANAGER -> RootManagersCopyKey.VERDICT_CONCEALED_MANAGER
            RootManagersOutcome.MANAGER_FOUND -> RootManagersCopyKey.VERDICT_MANAGER_FOUND
            RootManagersOutcome.WEAK_MATCH -> RootManagersCopyKey.VERDICT_WEAK_MATCH
            RootManagersOutcome.PERMISSION_ANCHOR -> RootManagersCopyKey.VERDICT_PERMISSION_ANCHOR
            RootManagersOutcome.ENUMERATION_UNAVAILABLE -> RootManagersCopyKey.VERDICT_ENUMERATION_UNAVAILABLE
            RootManagersOutcome.PROFILES_NOT_ENUMERATED -> RootManagersCopyKey.VERDICT_PROFILES_NOT_ENUMERATED
            RootManagersOutcome.PARTIAL -> RootManagersCopyKey.VERDICT_PARTIAL
            RootManagersOutcome.CLEAN -> RootManagersCopyKey.VERDICT_CLEAN
        },
    )

    private fun summary(report: RootManagersReport, outcome: RootManagersOutcome): UiText = when (outcome) {
        RootManagersOutcome.SCANNING -> message(RootManagersCopyKey.SUMMARY_SCANNING)
        RootManagersOutcome.FAILED -> issueCopy.first(report)
            ?: message(RootManagersCopyKey.SUMMARY_FAILED)
        RootManagersOutcome.CONCEALED_MANAGER -> message(
            RootManagersCopyKey.SUMMARY_CONCEALED_MANAGER,
            countArg(report.entries.size),
            TextArg.Nested(message(RootManagersCopyKey.SUMMARY_MATCH_NOT_ROOT)),
        )
        RootManagersOutcome.MANAGER_FOUND -> message(
            RootManagersCopyKey.SUMMARY_MANAGER_FOUND,
            countArg(report.entries.size),
            countArg(report.profilesSearched),
            countArg(report.entries.count { it.matchedCertificate != null }),
        )
        RootManagersOutcome.PERMISSION_ANCHOR -> message(
            RootManagersCopyKey.SUMMARY_PERMISSION_ANCHOR,
            TextArg.Literal(report.installerCanary.ownerPackageName.toString()),
            TextArg.Nested(message(RootManagersCopyKey.SUMMARY_PERMISSION_ANCHOR_DETAIL)),
        )
        RootManagersOutcome.WEAK_MATCH -> message(RootManagersCopyKey.SUMMARY_WEAK_MATCH)
        RootManagersOutcome.ENUMERATION_UNAVAILABLE -> issueCopy.first(report)
            ?: message(RootManagersCopyKey.SUMMARY_ENUMERATION_UNAVAILABLE)
        RootManagersOutcome.PROFILES_NOT_ENUMERATED ->
            message(RootManagersCopyKey.SUMMARY_PROFILES_NOT_ENUMERATED)
        RootManagersOutcome.PARTIAL -> message(
            RootManagersCopyKey.SUMMARY_PARTIAL,
            TextArg.Nested(joinCopyList(gapTexts(report))),
        )
        RootManagersOutcome.CLEAN -> message(
            RootManagersCopyKey.SUMMARY_CLEAN,
            countArg(report.appsChecked),
            countArg(report.profilesSearched),
            countArg(report.coverage.certificatesRead),
        )
    }

    private fun gapTexts(report: RootManagersReport): List<UiText> = buildList {
        if (report.profileScans.any { it.state != ProfileScanState.SEARCHED }) {
            add(message(RootManagersCopyKey.GAP_PROFILE_NOT_OBSERVED))
        }
        if (report.coverage.callerSelfObserved == false) {
            add(message(RootManagersCopyKey.GAP_CALLER_SELF_MISSING))
        }
        if (report.coverage.packageVisibility != InstalledPackageVisibility.FULL) {
            add(message(RootManagersCopyKey.GAP_PACKAGE_VISIBILITY_NOT_FULL))
        }
        if (report.coverage.certificatesUnavailable) {
            add(message(RootManagersCopyKey.GAP_NO_SIGNING_CERTIFICATE))
        }
    }.ifEmpty { listOf(message(RootManagersCopyKey.GAP_UNKNOWN_EVIDENCE)) }
}
