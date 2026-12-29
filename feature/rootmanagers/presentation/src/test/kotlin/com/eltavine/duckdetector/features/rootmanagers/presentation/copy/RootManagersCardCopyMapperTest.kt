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
import com.eltavine.duckdetector.features.rootmanagers.domain.CertificateFingerprint
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryObservation
import com.eltavine.duckdetector.features.rootmanagers.domain.InstallerCanaryState
import com.eltavine.duckdetector.features.rootmanagers.domain.ProfileScanState
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerAnchor
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerConfidence
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersCoverage
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.assertLiteral
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.count
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.entry
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.healthyReport
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.keysIn
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.literalArg
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.messageOf
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.nested
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.scan
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RootManagersCardCopyMapperTest {
    private val mapper = RootManagersCardCopyMapper()

    @Test
    fun loadingUsesPendingCopyAndExposesEveryReadySection() {
        val card = mapper.map(RootManagersReport.loading())

        messageOf(card.title, RootManagersCopyKey.TITLE)
        messageOf(card.subtitle, RootManagersCopyKey.SUBTITLE_PENDING)
        messageOf(card.verdict, RootManagersCopyKey.VERDICT_SCANNING)
        messageOf(card.summary, RootManagersCopyKey.SUMMARY_SCANNING)
        assertTrue(card.entryRows.isEmpty())
        assertTrue(card.profileRows.isEmpty())
        assertTrue(card.scanRows.isEmpty())
        assertEquals(4, card.headerFacts.size)
        assertEquals(1, card.impactRows.size)
        assertEquals(4, card.methodRows.size)
        val sections = card.sections
        messageOf(sections.matches, RootManagersCopyKey.SECTION_MATCHES)
        messageOf(sections.profiles, RootManagersCopyKey.SECTION_PROFILES)
        messageOf(sections.impact, RootManagersCopyKey.SECTION_IMPACT)
        messageOf(sections.methods, RootManagersCopyKey.SECTION_METHODS)
        messageOf(sections.scan, RootManagersCopyKey.SECTION_SCAN)
    }

    @Test
    fun failedSummaryKeepsRawIssueAndFallsBackWithoutOne() {
        val withIssue = mapper.map(RootManagersReport.failed("raw failure E_X"))
        messageOf(withIssue.subtitle, RootManagersCopyKey.SUBTITLE_PENDING)
        messageOf(withIssue.verdict, RootManagersCopyKey.VERDICT_FAILED)
        assertLiteral(withIssue.summary, "raw failure E_X")

        val fallback = mapper.map(RootManagersReport.failed("x").copy(issues = emptyList()))
        messageOf(fallback.verdict, RootManagersCopyKey.VERDICT_FAILED)
        messageOf(fallback.summary, RootManagersCopyKey.SUMMARY_FAILED)
    }

    @Test
    fun concealedManagerSummaryCarriesCountAndNestedPresenceLimit() {
        val entry = entry(
            anchors = setOf(RootManagerAnchor.PACKAGE_NAME, RootManagerAnchor.SIGNING_CERTIFICATE),
            certificate = CertificateFingerprint(32, "sha256:magisk"),
            hides = true,
        )
        val card = mapper.map(healthyReport(entries = listOf(entry)))

        messageOf(card.verdict, RootManagersCopyKey.VERDICT_CONCEALED_MANAGER)
        val subtitle = messageOf(card.subtitle, RootManagersCopyKey.SUBTITLE_READY)
        assertEquals(listOf(1L, 52L, 1L), subtitle.args.map(::count))
        val summary = messageOf(card.summary, RootManagersCopyKey.SUMMARY_CONCEALED_MANAGER)
        assertEquals(2, summary.args.size)
        assertEquals(1L, count(summary.args[0]))
        val limit = messageOf(nested(summary.args[1]), RootManagersCopyKey.SUMMARY_MATCH_NOT_ROOT)
        assertTrue(limit.args.isEmpty())
    }

    @Test
    fun managerFoundSummaryCountsProfilesAndCertificateMatches() {
        val certified = entry(
            anchors = setOf(RootManagerAnchor.SIGNING_CERTIFICATE),
            certificate = CertificateFingerprint(32, "sha256:magisk"),
        )
        val medium = entry(
            family = com.eltavine.duckdetector.features.rootmanagers.domain.RootManagerFamily.APATCH,
            packageName = "me.bmax.apatch",
            displayName = "APatch",
            confidence = RootManagerConfidence.MEDIUM,
            anchors = setOf(RootManagerAnchor.NATIVE_PAYLOAD),
        )
        val report = healthyReport(
            entries = listOf(certified, medium),
            scans = listOf(scan(0, appsChecked = 20), scan(10, appsChecked = 30)),
        )
        val card = mapper.map(report)

        messageOf(card.verdict, RootManagersCopyKey.VERDICT_MANAGER_FOUND)
        val summary = messageOf(card.summary, RootManagersCopyKey.SUMMARY_MANAGER_FOUND)
        assertEquals(listOf(2L, 2L, 1L), summary.args.map(::count))
        val subtitle = messageOf(card.subtitle, RootManagersCopyKey.SUBTITLE_READY)
        assertEquals(listOf(2L, 50L, 2L), subtitle.args.map(::count))
        assertEquals(2, card.entryRows.size)
        assertEquals(2, card.profileRows.size)
        assertEquals(4, card.headerFacts.size)
        assertEquals(4, card.methodRows.size)
        assertEquals(9, card.scanRows.size)
    }

    @Test
    fun weakMatchUsesItsOwnVerdictAndSummary() {
        val card = mapper.map(
            healthyReport(entries = listOf(entry(confidence = RootManagerConfidence.LOW))),
        )

        messageOf(card.verdict, RootManagersCopyKey.VERDICT_WEAK_MATCH)
        val summary = messageOf(card.summary, RootManagersCopyKey.SUMMARY_WEAK_MATCH)
        assertTrue(summary.args.isEmpty())
    }

    @Test
    fun permissionAnchorSummaryKeepsRawOwnerAndNestedExplanation() {
        val observation = InstallerCanaryObservation(
            state = InstallerCanaryState.PERMISSION_OWNER_OBSERVED,
            ownerPackageName = "com.example.owner",
        )
        val card = mapper.map(healthyReport().copy(installerCanary = observation))

        messageOf(card.verdict, RootManagersCopyKey.VERDICT_PERMISSION_ANCHOR)
        val summary = messageOf(card.summary, RootManagersCopyKey.SUMMARY_PERMISSION_ANCHOR)
        assertEquals(2, summary.args.size)
        assertEquals("com.example.owner", literalArg(summary.args[0]))
        val detail = messageOf(nested(summary.args[1]), RootManagersCopyKey.SUMMARY_PERMISSION_ANCHOR_DETAIL)
        assertTrue(detail.args.isEmpty())
    }

    @Test
    fun unavailableEnumerationKeepsRawIssueAndFallsBackWithoutOne() {
        val withIssue = mapper.map(RootManagersReport.unavailable("enumeration denied E_X"))
        messageOf(withIssue.verdict, RootManagersCopyKey.VERDICT_ENUMERATION_UNAVAILABLE)
        assertLiteral(withIssue.summary, "enumeration denied E_X")
        val subtitle = messageOf(withIssue.subtitle, RootManagersCopyKey.SUBTITLE_READY)
        assertEquals(listOf(0L, 0L, 0L), subtitle.args.map(::count))

        val fallback = mapper.map(RootManagersReport.unavailable("x").copy(issues = emptyList()))
        messageOf(fallback.summary, RootManagersCopyKey.SUMMARY_ENUMERATION_UNAVAILABLE)
    }

    @Test
    fun undecidableEnumerationReportsProfilesNotEnumerated() {
        val card = mapper.map(RootManagersReport.undecidable("no profiles returned"))

        messageOf(card.verdict, RootManagersCopyKey.VERDICT_PROFILES_NOT_ENUMERATED)
        messageOf(card.summary, RootManagersCopyKey.SUMMARY_PROFILES_NOT_ENUMERATED)
    }

    @Test
    fun partialSummaryCombinesEveryTypedGap() {
        val report = RootManagersReport.evaluated(
            entries = emptyList(),
            profileScans = listOf(
                scan(0, ProfileScanState.SEARCHED, appsChecked = 10),
                scan(10, ProfileScanState.EMPTY, appsChecked = 0),
            ),
            coverage = RootManagersCoverage(
                callerSelfObserved = false,
                packageVisibility = InstalledPackageVisibility.RESTRICTED,
                certificatesRead = 0,
                certificateReadFailures = 2,
            ),
        )
        val card = mapper.map(report)

        messageOf(card.verdict, RootManagersCopyKey.VERDICT_PARTIAL)
        val summary = messageOf(card.summary, RootManagersCopyKey.SUMMARY_PARTIAL)
        assertEquals(1, summary.args.size)
        val combined = nested(summary.args[0])
        assertEquals(
            setOf(
                RootManagersCopyKey.GAP_PROFILE_NOT_OBSERVED,
                RootManagersCopyKey.GAP_CALLER_SELF_MISSING,
                RootManagersCopyKey.GAP_PACKAGE_VISIBILITY_NOT_FULL,
                RootManagersCopyKey.GAP_NO_SIGNING_CERTIFICATE,
                RootManagersCopyKey.LIST_COMMA,
            ),
            keysIn(combined),
        )
    }

    @Test
    fun partialSummaryFallsBackWhenOnlyCanaryCoverageIsIncomplete() {
        val report = healthyReport().copy(
            installerCanary = InstallerCanaryObservation(state = InstallerCanaryState.UNSUPPORTED),
        )
        val card = mapper.map(report)

        messageOf(card.verdict, RootManagersCopyKey.VERDICT_PARTIAL)
        val summary = messageOf(card.summary, RootManagersCopyKey.SUMMARY_PARTIAL)
        val combined = nested(summary.args.single())
        messageOf(combined, RootManagersCopyKey.GAP_UNKNOWN_EVIDENCE)
        assertEquals(
            setOf(RootManagersCopyKey.SUMMARY_PARTIAL, RootManagersCopyKey.GAP_UNKNOWN_EVIDENCE),
            keysIn(summary),
        )
        assertFalse(keysIn(summary).contains(RootManagersCopyKey.LIST_COMMA))
    }

    @Test
    fun cleanSummaryCarriesCheckedAppsProfilesAndCertificates() {
        val report = healthyReport(
            scans = listOf(scan(0, appsChecked = 20), scan(10, appsChecked = 30)),
            coverage = RootManagersCopyFixtures.completeCoverage().copy(certificatesRead = 7),
        )
        val card = mapper.map(report)

        messageOf(card.verdict, RootManagersCopyKey.VERDICT_CLEAN)
        val summary = messageOf(card.summary, RootManagersCopyKey.SUMMARY_CLEAN)
        assertEquals(listOf(50L, 2L, 7L), summary.args.map(::count))
        val subtitle = messageOf(card.subtitle, RootManagersCopyKey.SUBTITLE_READY)
        assertEquals(listOf(0L, 50L, 2L), subtitle.args.map(::count))
        assertEquals(0, card.entryRows.size)
        assertEquals(2, card.profileRows.size)
    }
}
