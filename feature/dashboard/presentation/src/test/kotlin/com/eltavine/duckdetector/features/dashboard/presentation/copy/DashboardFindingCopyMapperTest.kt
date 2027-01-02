/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.dashboard.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardFindingKind
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardFindings
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardOverview
import org.junit.Assert.assertEquals
import org.junit.Test

class DashboardFindingCopyMapperTest {

    @Test
    fun `finding copy routes only by typed kind and keeps detector-published strings canonical`() {
        val detector = DashboardCopyMapper.findingCopy(
            kind = DashboardFindingKind.DETECTOR,
            detectorTitle = "Danger",
            headline = "Start with TEE.",
            detail = "Scan status",
            displaySeverity = DetectionSeverity.DANGER,
        )
        assertEquals(UiText.Message(DashboardCopyKey.SEVERITY_HIGH), detector.severityLabel)
        assertEquals(
            DashboardFindingContentCopy.DetectorSourced(
                title = UiText.Literal("Danger"),
                headline = UiText.Literal("Start with TEE."),
                detail = listOf(UiText.Literal("Scan status")),
            ),
            detector.content,
        )

        val scan = DashboardCopyMapper.findingCopy(
            kind = DashboardFindingKind.SCAN_STATUS,
            detectorTitle = "Danger",
            headline = "Overview",
            detail = "Clear",
            displaySeverity = DetectionSeverity.INFO,
        )
        assertEquals(UiText.Message(DashboardCopyKey.SEVERITY_CHECK), scan.severityLabel)
        assertEquals(
            DashboardFindingContentCopy.DashboardOwned(
                title = UiText.Message(DashboardCopyKey.FINDING_SCAN_STATUS_TITLE),
                headline = UiText.Message(DashboardCopyKey.FINDING_SCAN_STATUS_HEADLINE),
                detail = UiText.Message(DashboardCopyKey.FINDING_SCAN_STATUS_DETAIL),
            ),
            scan.content,
        )

        val overview = DashboardCopyMapper.findingCopy(
            kind = DashboardFindingKind.OVERVIEW,
            detectorTitle = "Scan status",
            headline = "Danger",
            detail = "High",
            displaySeverity = DetectionSeverity.ALL_CLEAR,
        )
        assertEquals(UiText.Message(DashboardCopyKey.SEVERITY_CLEAR), overview.severityLabel)
        assertEquals(
            DashboardFindingContentCopy.DashboardOwned(
                title = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_TITLE),
                headline = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_HEADLINE),
                detail = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_DETAIL),
            ),
            overview.content,
        )
    }

    @Test
    fun `finding copy maps each display severity to its own label`() {
        val expected = mapOf(
            DetectionSeverity.DANGER to DashboardCopyKey.SEVERITY_HIGH,
            DetectionSeverity.WARNING to DashboardCopyKey.SEVERITY_MEDIUM,
            DetectionSeverity.INFO to DashboardCopyKey.SEVERITY_CHECK,
            DetectionSeverity.ALL_CLEAR to DashboardCopyKey.SEVERITY_CLEAR,
        )
        for ((severity, key) in expected) {
            val copy = DashboardCopyMapper.findingCopy(
                kind = DashboardFindingKind.OVERVIEW,
                detectorTitle = "",
                headline = "",
                detail = "",
                displaySeverity = severity,
            )
            assertEquals("$severity severity label", UiText.Message(key), copy.severityLabel)
        }
    }

    @Test
    fun `builders attach typed copy while leaving canonical export fields unchanged`() {
        val overview = buildDashboardOverview(
            contributions = listOf(
                summary("tee", "TEE", DetectorStatus.danger(), findingDetail = "Compact detail"),
                summary("soter", "Soter", DetectorStatus.warning()),
            ),
            scanDurationMillis = 1_500L,
            scanCompletedAtEpochMillis = 1_700_000_000_000L,
        )
        assertEquals("Danger", overview.headline)
        assertEquals("Start with TEE and Soter.", overview.summary)
        assertEquals(UiText.Message(DashboardCopyKey.HEADLINE_DANGER), overview.copy.headline)
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_DANGER,
                listOf(
                    TextArg.Nested(
                        UiText.Message(
                            DashboardCopyKey.FOCUS_PAIR,
                            listOf(
                                TextArg.Nested(UiText.Literal("TEE")),
                                TextArg.Nested(UiText.Literal("Soter")),
                            ),
                        ),
                    ),
                ),
            ),
            overview.copy.summary,
        )
        assertEquals(
            DashboardCopyKey.METRIC_DANGER,
            (overview.copy.metrics.first().label as UiText.Message).key,
        )

        val detectorFinding = buildDashboardFindings(
            listOf(summary("tee", "TEE", DetectorStatus.danger(), findingDetail = "Compact detail")),
        ).single()
        assertEquals("TEE", detectorFinding.detectorTitle)
        assertEquals("Compact detail", detectorFinding.detail)
        assertEquals(
            DashboardFindingContentCopy.DetectorSourced(
                title = UiText.Literal("TEE"),
                headline = UiText.Literal("Headline"),
                detail = listOf(UiText.Literal("Compact detail")),
            ),
            detectorFinding.copy.content,
        )

        val statusFinding = buildDashboardFindings(
            listOf(summary("pending", "Pending module", DetectorStatus.info(InfoKind.SUPPORT), ready = false)),
        ).single()
        assertEquals(DashboardFindingKind.SCAN_STATUS, statusFinding.kind)
        assertEquals("Scan status", statusFinding.detectorTitle)
        assertEquals(
            DashboardFindingContentCopy.DashboardOwned(
                title = UiText.Message(DashboardCopyKey.FINDING_SCAN_STATUS_TITLE),
                headline = UiText.Message(DashboardCopyKey.FINDING_SCAN_STATUS_HEADLINE),
                detail = UiText.Message(DashboardCopyKey.FINDING_SCAN_STATUS_DETAIL),
            ),
            statusFinding.copy.content,
        )

        val overviewFinding = buildDashboardFindings(
            listOf(summary("clean", "Clean module", DetectorStatus.allClear())),
        ).single()
        assertEquals(DashboardFindingKind.OVERVIEW, overviewFinding.kind)
        assertEquals("Overview", overviewFinding.detectorTitle)
        assertEquals(
            DashboardFindingContentCopy.DashboardOwned(
                title = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_TITLE),
                headline = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_HEADLINE),
                detail = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_DETAIL),
            ),
            overviewFinding.copy.content,
        )
    }

    @Test
    fun `typed detector copy flows into the finding without changing canonical export fields`() {
        val typed = FakeDetectorCopy(
            title = UiText.Message(DashboardCopyKey.SEVERITY_HIGH),
            verdict = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_HEADLINE),
            summaryParagraphs = listOf(UiText.Literal("first paragraph"), UiText.Literal("second paragraph")),
            findingDetail = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_DETAIL),
        )
        val source = summary(
            id = "tee",
            title = "TEE",
            status = DetectorStatus.danger(),
            headline = "Canonical headline",
            summary = "Canonical summary",
            findingDetail = "Canonical detail",
        ).copy(typedCopy = typed)

        val finding = buildDashboardFindings(listOf(source)).single()

        assertEquals(typed, finding.detectorCopy)
        assertEquals("TEE", finding.detectorTitle)
        assertEquals("Canonical headline", finding.headline)
        assertEquals("Canonical detail", finding.detail)
        assertEquals(
            DashboardFindingContentCopy.DetectorSourced(
                title = typed.title,
                headline = typed.verdict,
                detail = listOf(typed.findingDetail!!),
            ),
            finding.copy.content,
        )
    }

    @Test
    fun `typed detector copy without a finding detail keeps every summary paragraph`() {
        val typed = FakeDetectorCopy(
            title = UiText.Literal("Title"),
            verdict = UiText.Literal("Verdict"),
            summaryParagraphs = listOf(UiText.Literal("first"), UiText.Literal("second")),
        )
        val source = summary(
            id = "selinux",
            title = "SELinux",
            status = DetectorStatus.warning(),
            summary = "Paragraph one\n\nParagraph two",
        ).copy(typedCopy = typed)

        val content = buildDashboardFindings(listOf(source)).single().copy.content

        assertEquals(
            DashboardFindingContentCopy.DetectorSourced(
                title = typed.title,
                headline = typed.verdict,
                detail = typed.summaryParagraphs,
            ),
            content,
        )
        assertEquals("Paragraph one\n\nParagraph two", source.summary)
    }

    @Test
    fun `chrome loading section and export feedback carry typed arguments`() {
        val chrome = DashboardCopyMapper.overviewChromeCopy(
            versionName = "2.4.0",
            versionCode = 20_400L,
            formattedBuildTimeUtc = "2026-12-28 00:00",
        )
        assertEquals(
            UiText.Message(
                DashboardCopyKey.VERSION_LABEL,
                listOf(TextArg.Literal("2.4.0"), TextArg.Literal("20400")),
            ),
            chrome.versionLabel,
        )
        assertEquals(
            UiText.Message(DashboardCopyKey.BUILD_TIME_UTC, listOf(TextArg.Literal("2026-12-28 00:00"))),
            chrome.buildTimeLabel,
        )
        assertEquals(UiText.Message(DashboardCopyKey.EXPORT_REPORT_HINT), chrome.exportHint)

        assertEquals(
            DashboardLoadingCopy(
                title = UiText.Message(DashboardCopyKey.LOADING_TITLE),
                summary = UiText.Message(
                    DashboardCopyKey.LOADING_SUMMARY,
                    listOf(TextArg.Count(17L), TextArg.Count(22L)),
                ),
            ),
            DashboardCopyMapper.loadingCopy(17, 22),
        )
        assertEquals(
            DashboardDetectorSectionCopy(
                title = UiText.Message(DashboardCopyKey.DETECTORS_SECTION_TITLE),
                count = UiText.Message(
                    DashboardCopyKey.DETECTORS_COUNT,
                    listOf(TextArg.Count(12L)),
                ),
            ),
            DashboardCopyMapper.detectorSectionCopy(12),
        )
        assertEquals(UiText.Message(DashboardCopyKey.REPORT_SAVED), DashboardCopyMapper.reportSavedCopy())
        assertEquals(
            UiText.Message(DashboardCopyKey.REPORT_SAVE_FAILED, listOf(TextArg.Literal("disk full"))),
            DashboardCopyMapper.reportSaveFailedCopy("disk full"),
        )
        assertEquals(
            UiText.Message(DashboardCopyKey.REPORT_SAVE_FAILED_UNKNOWN),
            DashboardCopyMapper.reportSaveFailedCopy(null),
        )
        assertEquals(
            UiText.Message(DashboardCopyKey.REPORT_SAVE_FAILED_UNKNOWN),
            DashboardCopyMapper.reportSaveFailedCopy("   "),
        )
    }

    private fun summary(
        id: String,
        title: String,
        status: DetectorStatus,
        ready: Boolean = true,
        headline: String = "Headline",
        summary: String = "Summary",
        findingDetail: String? = null,
    ): DetectorSummary = DetectorSummary(
        id = DetectorId(id),
        title = title,
        status = status,
        headline = headline,
        summary = summary,
        ready = ready,
        findingDetail = findingDetail,
    )

    private class FakeDetectorCopy(
        override val title: UiText,
        override val verdict: UiText,
        override val summaryParagraphs: List<UiText>,
        override val findingDetail: UiText? = null,
    ) : DetectorHeadlineCopy
}
