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

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersIssue
import com.eltavine.duckdetector.features.rootmanagers.domain.RootManagersReport
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.assertLiteral
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.completeCoverage
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.count
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.healthyReport
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.literalArg
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.messageOf
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.nested
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyFixtures.scan
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RootManagersIssueCopyMapperTest {
    private val mapper = RootManagersIssueCopyMapper()
    private val cards = RootManagersCardCopyMapper()
    private val rows = RootManagersRowsCopyMapper()

    @Test
    fun fixedIssuesMapToDedicatedKeysWithoutArguments() {
        val expected = listOf(
            RootManagersIssue.LauncherServiceUnavailable to
                RootManagersCopyKey.ISSUE_LAUNCHER_SERVICE_UNAVAILABLE,
            RootManagersIssue.NoAccessibleProfiles to RootManagersCopyKey.ISSUE_NO_ACCESSIBLE_PROFILES,
            RootManagersIssue.NoAccessibleProfileWithLauncherActivity to
                RootManagersCopyKey.ISSUE_NO_PROFILE_WITH_LAUNCHER_ACTIVITY,
            RootManagersIssue.ZygotePreloadFieldUnavailable to
                RootManagersCopyKey.ISSUE_ZYGOTE_PRELOAD_FIELD_UNAVAILABLE,
        )
        for ((issue, key) in expected) {
            val text = messageOf(mapper.text(issue), key)
            assertTrue(text.args.isEmpty())
        }
    }

    @Test
    fun parameterizedIssuesKeepCountsAndRawDetailsAsStructuredArguments() {
        val listDenied = messageOf(
            mapper.text(RootManagersIssue.ProfileListDenied("SecurityException: denied")),
            RootManagersCopyKey.ISSUE_PROFILE_LIST_DENIED,
        )
        assertEquals("SecurityException: denied", literalArg(listDenied.args.single()))

        val profileDenied = messageOf(
            mapper.text(RootManagersIssue.ProfileDenied(10, "SecurityException: profile denied")),
            RootManagersCopyKey.ISSUE_PROFILE_DENIED,
        )
        assertEquals(listOf(10L), profileDenied.args.take(1).map(::count))
        assertEquals("SecurityException: profile denied", literalArg(profileDenied.args[1]))

        val emptyProfile = messageOf(
            mapper.text(RootManagersIssue.ProfileWithoutLauncherActivity(11)),
            RootManagersCopyKey.ISSUE_PROFILE_NO_LAUNCHER_ACTIVITY,
        )
        assertEquals(11L, count(emptyProfile.args.single()))

        val sweep = messageOf(
            mapper.text(RootManagersIssue.PackageSweepUnavailable("SecurityException: sweep denied")),
            RootManagersCopyKey.ISSUE_PACKAGE_SWEEP_UNAVAILABLE,
        )
        assertEquals("SecurityException: sweep denied", literalArg(sweep.args.single()))

        val certificates = messageOf(
            mapper.text(RootManagersIssue.CertificateReadFailures(3)),
            RootManagersCopyKey.ISSUE_CERTIFICATES_MISSING,
        )
        assertEquals(3L, count(certificates.args.single()))

        val payloads = messageOf(
            mapper.text(RootManagersIssue.PayloadDirectoryFailures(2)),
            RootManagersCopyKey.ISSUE_PAYLOAD_DIRECTORIES_UNREADABLE,
        )
        assertEquals(2L, count(payloads.args.single()))
    }

    @Test
    fun rawIssueStaysLiteralAndIsNeverWrappedInTypedCopy() {
        assertLiteral(mapper.text(RootManagersIssue.Raw("IllegalStateException: boom")), "IllegalStateException: boom")
        assertEquals(
            UiText.Literal("IllegalStateException: boom"),
            mapper.first(report(listOf(RootManagersIssue.Raw("IllegalStateException: boom")))),
        )
        assertNull(mapper.first(healthyReport()))
    }

    @Test
    fun detailJoinsTypedIssuesWithTypedLineBreaksAndKeepsEmbeddedRawLiteral() {
        val detail = mapper.detail(
            report(
                listOf(
                    RootManagersIssue.ProfileDenied(10, "SecurityException: denied"),
                    RootManagersIssue.Raw("legacy raw E_X"),
                    RootManagersIssue.CertificateReadFailures(2),
                ),
            ),
        )
        val root = messageOf(detail, RootManagersCopyKey.LIST_NEWLINE)
        val left = messageOf(nested(root.args[0]), RootManagersCopyKey.LIST_NEWLINE)
        val denied = messageOf(nested(left.args[0]), RootManagersCopyKey.ISSUE_PROFILE_DENIED)
        assertEquals(10L, count(denied.args[0]))
        assertEquals("SecurityException: denied", literalArg(denied.args[1]))
        assertLiteral(nested(left.args[1]), "legacy raw E_X")
        val certificates = messageOf(nested(root.args[1]), RootManagersCopyKey.ISSUE_CERTIFICATES_MISSING)
        assertEquals(2L, count(certificates.args.single()))
    }

    @Test
    fun rawOnlyReportsKeepTheLegacyJoinedLiteralWithOrWithoutTypedMetadata() {
        val rawKinds = listOf(
            RootManagersIssue.Raw("first raw issue"),
            RootManagersIssue.Raw("second raw issue"),
        )
        assertLiteral(mapper.detail(report(rawKinds)), "first raw issue\nsecond raw issue")
        assertLiteral(
            mapper.detail(healthyReport(issues = listOf("first raw issue", "second raw issue"))),
            "first raw issue\nsecond raw issue",
        )
        assertLiteral(mapper.detail(healthyReport(issues = listOf("single raw issue"))), "single raw issue")
    }

    @Test
    fun cardSummariesUseTypedFirstIssueWhileRawFailuresAndMissingIssuesStayUnchanged() {
        val typed = RootManagersIssue.ProfileListDenied("SecurityException: denied")
        val failed = RootManagersReport.failed("legacy failure").copy(
            issues = listOf(typed.canonicalEnglish()),
            issueKinds = listOf(typed),
        )
        val failedSummary = messageOf(cards.map(failed).summary, RootManagersCopyKey.ISSUE_PROFILE_LIST_DENIED)
        assertEquals("SecurityException: denied", literalArg(failedSummary.args.single()))
        assertEquals(listOf(typed.canonicalEnglish()), failed.issues)

        val unavailable = RootManagersReport.unavailable(typed)
        val unavailableSummary = messageOf(
            cards.map(unavailable).summary,
            RootManagersCopyKey.ISSUE_PROFILE_LIST_DENIED,
        )
        assertEquals("SecurityException: denied", literalArg(unavailableSummary.args.single()))
        assertEquals(listOf(typed.canonicalEnglish()), unavailable.issues)

        val raw = cards.map(RootManagersReport.failed("raw failure E_X"))
        assertLiteral(raw.summary, "raw failure E_X")
    }

    @Test
    fun rowsExposeTypedIssueDetailsWhileHiddenEvidenceKeepsCanonicalEnglish() {
        val kinds = listOf(
            RootManagersIssue.ProfileListDenied("SecurityException: denied"),
            RootManagersIssue.ZygotePreloadFieldUnavailable,
        )
        val report = report(kinds)
        val row = rows.scanRows(report).last()

        messageOf(row.label, RootManagersCopyKey.LABEL_ISSUES)
        assertEquals(2L, count(messageOf(row.value, RootManagersCopyKey.COUNT_VALUE).args.single()))
        val detail = messageOf(requireNotNull(row.detail), RootManagersCopyKey.LIST_NEWLINE)
        val denied = messageOf(nested(detail.args[0]), RootManagersCopyKey.ISSUE_PROFILE_LIST_DENIED)
        assertEquals("SecurityException: denied", literalArg(denied.args.single()))
        messageOf(nested(detail.args[1]), RootManagersCopyKey.ISSUE_ZYGOTE_PRELOAD_FIELD_UNAVAILABLE)
        assertEquals(true, row.detailMonospace)
        assertEquals(kinds.map(RootManagersIssue::canonicalEnglish), report.issues)
        val hidden = requireNotNull(row.hiddenCopyText)
        assertTrue(hidden.contains(kinds[0].canonicalEnglish()))
        assertTrue(hidden.contains(kinds[1].canonicalEnglish()))
    }

    private fun report(kinds: List<RootManagersIssue>) = RootManagersReport.evaluated(
        entries = emptyList(),
        profileScans = listOf(scan()),
        coverage = completeCoverage(),
        issues = kinds.map(RootManagersIssue::canonicalEnglish),
        issueKinds = kinds,
    )
}
