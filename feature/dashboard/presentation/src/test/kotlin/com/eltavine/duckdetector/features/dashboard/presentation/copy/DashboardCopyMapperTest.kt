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

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetric
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetricModel
import com.eltavine.duckdetector.features.dashboard.presentation.model.OverviewVerdict
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardOverview
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Test

class DashboardCopyMapperTest {

    @Test
    fun `danger overview copy is typed and preserves metric order values and highlights`() {
        val teeTitle = UiText.Message(TestDetectorTitleKey.TEE)
        val soterTitle = UiText.Message(TestDetectorTitleKey.SOTER)
        val copy = DashboardCopyMapper.overviewCopy(
            verdict = OverviewVerdict.DANGER,
            focusTitles = listOf(teeTitle, soterTitle),
            metrics = metricModels(),
            titleDescribesCompletedScan = false,
            scanDurationMillis = null,
            scanCompletedAtEpochMillis = null,
        )

        assertEquals(UiText.Message(DashboardCopyKey.HEADLINE_DANGER), copy.headline)
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_DANGER,
                listOf(
                    TextArg.Nested(
                        UiText.Message(
                            DashboardCopyKey.FOCUS_PAIR,
                            listOf(TextArg.Nested(teeTitle), TextArg.Nested(soterTitle)),
                        ),
                    ),
                ),
            ),
            copy.summary,
        )
        assertEquals(UiText.Message(DashboardCopyKey.SECURITY_OVERVIEW), copy.title)
        assertEquals(
            listOf(
                DashboardOverviewMetric.DANGER,
                DashboardOverviewMetric.WARNING,
                DashboardOverviewMetric.READY,
                DashboardOverviewMetric.PENDING,
            ),
            copy.metrics.map { it.metric },
        )
        assertEquals(listOf("1", "1", "2", "0"), copy.metrics.map { it.value })
        assertEquals(listOf(true, true, true, false), copy.metrics.map { it.isHighlighted })
        assertEquals(
            listOf(
                DashboardCopyKey.METRIC_DANGER,
                DashboardCopyKey.METRIC_WARNING,
                DashboardCopyKey.METRIC_READY,
                DashboardCopyKey.METRIC_PENDING,
            ).map { UiText.Message(it) },
            copy.metrics.map { it.label },
        )
    }

    @Test
    fun `all verdicts choose their own headline and summary descriptors`() {
        val expected = mapOf(
            OverviewVerdict.DANGER to (DashboardCopyKey.HEADLINE_DANGER to DashboardCopyKey.SUMMARY_DANGER),
            OverviewVerdict.WARNING to (DashboardCopyKey.HEADLINE_WARNING to DashboardCopyKey.SUMMARY_WARNING),
            OverviewVerdict.INFO to (DashboardCopyKey.HEADLINE_INFO to DashboardCopyKey.SUMMARY_INFO),
            OverviewVerdict.READY to (DashboardCopyKey.HEADLINE_READY to DashboardCopyKey.SUMMARY_READY),
            OverviewVerdict.PENDING to (DashboardCopyKey.HEADLINE_PENDING to DashboardCopyKey.SUMMARY_PENDING),
            OverviewVerdict.OK to (DashboardCopyKey.HEADLINE_OK to DashboardCopyKey.SUMMARY_OK),
        )
        val focusKeys = setOf(
            OverviewVerdict.DANGER,
            OverviewVerdict.WARNING,
            OverviewVerdict.INFO,
        )
        for ((verdict, keys) in expected) {
            val teeTitle = UiText.Message(TestDetectorTitleKey.TEE)
            val copy = DashboardCopyMapper.overviewCopy(
                verdict = verdict,
                focusTitles = listOf(teeTitle),
                metrics = metricModels(),
                titleDescribesCompletedScan = false,
                scanDurationMillis = null,
                scanCompletedAtEpochMillis = null,
            )
            assertEquals(UiText.Message(keys.first), copy.headline)
            val args = if (verdict in focusKeys) {
                listOf(TextArg.Nested(teeTitle))
            } else {
                emptyList()
            }
            assertEquals(UiText.Message(keys.second, args), copy.summary)
        }
    }

    @Test
    fun `summary focus uses empty single or pair descriptors and ignores later titles`() {
        fun summary(focusTitles: List<UiText>): UiText = DashboardCopyMapper.overviewCopy(
            verdict = OverviewVerdict.WARNING,
            focusTitles = focusTitles,
            metrics = metricModels(),
            titleDescribesCompletedScan = false,
            scanDurationMillis = null,
            scanCompletedAtEpochMillis = null,
        ).summary

        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_WARNING,
                listOf(TextArg.Nested(UiText.Literal(""))),
            ),
            summary(emptyList()),
        )
        val only = UiText.Message(TestDetectorTitleKey.TEE)
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_WARNING,
                listOf(TextArg.Nested(only)),
            ),
            summary(listOf(only)),
        )
        val first = UiText.Message(TestDetectorTitleKey.TEE)
        val second = UiText.Message(TestDetectorTitleKey.SOTER)
        val later = UiText.Message(TestDetectorTitleKey.LATER)
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_WARNING,
                listOf(
                    TextArg.Nested(
                        UiText.Message(
                            DashboardCopyKey.FOCUS_PAIR,
                            listOf(TextArg.Nested(first), TextArg.Nested(second)),
                        ),
                    ),
                ),
            ),
            summary(listOf(first, second, later)),
        )
    }

    @Test
    fun `completed scan title nests duration copy across thresholds`() {
        val completedAt = 1_700_000_000_000L
        val scanTime = formatExpectedScanTime(completedAt)
        fun title(duration: Long): UiText = DashboardCopyMapper.overviewCopy(
            verdict = OverviewVerdict.READY,
            focusTitles = emptyList(),
            metrics = metricModels(),
            titleDescribesCompletedScan = true,
            scanDurationMillis = duration,
            scanCompletedAtEpochMillis = completedAt,
        ).title

        assertEquals(
            UiText.Message(
                DashboardCopyKey.SCAN_COMPLETED_TITLE,
                listOf(
                    TextArg.Literal(scanTime),
                    TextArg.Nested(
                        UiText.Message(
                            DashboardCopyKey.DURATION_MS,
                            listOf(TextArg.Literal("250")),
                        ),
                    ),
                ),
            ),
            title(250L),
        )
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SCAN_COMPLETED_TITLE,
                listOf(
                    TextArg.Literal(scanTime),
                    TextArg.Nested(
                        UiText.Message(
                            DashboardCopyKey.DURATION_SECONDS,
                            listOf(TextArg.Literal("1.5")),
                        ),
                    ),
                ),
            ),
            title(1_500L),
        )
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SCAN_COMPLETED_TITLE,
                listOf(
                    TextArg.Literal(scanTime),
                    TextArg.Nested(
                        UiText.Message(
                            DashboardCopyKey.DURATION_SECONDS,
                            listOf(TextArg.Literal("13")),
                        ),
                    ),
                ),
            ),
            title(12_600L),
        )
    }

    @Test
    fun `unfinished overview keeps security title even with stale scan timings`() {
        val copy = DashboardCopyMapper.overviewCopy(
            verdict = OverviewVerdict.PENDING,
            focusTitles = emptyList(),
            metrics = metricModels(),
            titleDescribesCompletedScan = false,
            scanDurationMillis = 1_500L,
            scanCompletedAtEpochMillis = 1_700_000_000_000L,
        )

        assertEquals(UiText.Message(DashboardCopyKey.SECURITY_OVERVIEW), copy.title)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `completed scan title requires completion time`() {
        DashboardCopyMapper.overviewCopy(
            verdict = OverviewVerdict.READY,
            focusTitles = emptyList(),
            metrics = metricModels(),
            titleDescribesCompletedScan = true,
            scanDurationMillis = 1_500L,
            scanCompletedAtEpochMillis = null,
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun `completed scan title requires duration`() {
        DashboardCopyMapper.overviewCopy(
            verdict = OverviewVerdict.READY,
            focusTitles = emptyList(),
            metrics = metricModels(),
            titleDescribesCompletedScan = true,
            scanDurationMillis = null,
            scanCompletedAtEpochMillis = 1_700_000_000_000L,
        )
    }

    private fun metricModels(): List<DashboardOverviewMetricModel> = buildDashboardOverview(
        contributions = listOf(
            summary("tee", "TEE", DetectorStatus.danger()),
            summary("soter", "Soter", DetectorStatus.warning()),
        ),
    ).metrics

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

    private fun formatExpectedScanTime(epochMillis: Long): String {
        val formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.US)
        return Instant.ofEpochMilli(epochMillis)
            .atZone(ZoneId.systemDefault())
            .format(formatter)
    }

    private enum class TestDetectorTitleKey : CopyKey {
        TEE,
        SOTER,
        LATER,
    }
}
