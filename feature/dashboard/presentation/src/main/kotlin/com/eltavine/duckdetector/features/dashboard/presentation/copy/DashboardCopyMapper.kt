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

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardFindingKind
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetric
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetricModel
import com.eltavine.duckdetector.features.dashboard.presentation.model.OverviewVerdict
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Maps typed dashboard models to [UiText] descriptors using only semantic fields (verdict, kind,
 * severity, metric). It never inspects the canonical English strings kept for export.
 */
object DashboardCopyMapper {

    fun overviewCopy(
        verdict: OverviewVerdict,
        focusTitles: List<UiText>,
        metrics: List<DashboardOverviewMetricModel>,
        titleDescribesCompletedScan: Boolean,
        scanDurationMillis: Long?,
        scanCompletedAtEpochMillis: Long?,
    ): DashboardOverviewCopy = DashboardOverviewCopy(
        title = titleCopy(
            titleDescribesCompletedScan = titleDescribesCompletedScan,
            scanDurationMillis = scanDurationMillis,
            scanCompletedAtEpochMillis = scanCompletedAtEpochMillis,
        ),
        headline = UiText.Message(
            when (verdict) {
                OverviewVerdict.DANGER -> DashboardCopyKey.HEADLINE_DANGER
                OverviewVerdict.WARNING -> DashboardCopyKey.HEADLINE_WARNING
                OverviewVerdict.INFO -> DashboardCopyKey.HEADLINE_INFO
                OverviewVerdict.READY -> DashboardCopyKey.HEADLINE_READY
                OverviewVerdict.PENDING -> DashboardCopyKey.HEADLINE_PENDING
                OverviewVerdict.OK -> DashboardCopyKey.HEADLINE_OK
            },
        ),
        summary = summaryCopy(verdict = verdict, focusTitles = focusTitles),
        metrics = metrics.map(::metricCopy),
    )

    fun findingCopy(
        kind: DashboardFindingKind,
        detectorTitle: String,
        headline: String,
        detail: String,
        displaySeverity: DetectionSeverity,
        detectorCopy: DetectorHeadlineCopy? = null,
    ): DashboardFindingCopy = DashboardFindingCopy(
        severityLabel = UiText.Message(
            when (displaySeverity) {
                DetectionSeverity.DANGER -> DashboardCopyKey.SEVERITY_HIGH
                DetectionSeverity.WARNING -> DashboardCopyKey.SEVERITY_MEDIUM
                DetectionSeverity.INFO -> DashboardCopyKey.SEVERITY_CHECK
                DetectionSeverity.ALL_CLEAR -> DashboardCopyKey.SEVERITY_CLEAR
            },
        ),
        content = when (kind) {
            DashboardFindingKind.DETECTOR -> DashboardFindingContentCopy.DetectorSourced(
                title = detectorCopy?.title ?: UiText.Literal(detectorTitle),
                headline = detectorCopy?.verdict ?: UiText.Literal(headline),
                // Explicit transitional fallback for a detector whose card does not publish typed
                // copy yet; it emits the canonical string verbatim rather than translating it.
                detail = detectorCopy?.let(::detectorDetailCopy) ?: listOf(UiText.Literal(detail)),
            )
            DashboardFindingKind.SCAN_STATUS -> DashboardFindingContentCopy.DashboardOwned(
                title = UiText.Message(DashboardCopyKey.FINDING_SCAN_STATUS_TITLE),
                headline = UiText.Message(DashboardCopyKey.FINDING_SCAN_STATUS_HEADLINE),
                detail = UiText.Message(DashboardCopyKey.FINDING_SCAN_STATUS_DETAIL),
            )
            DashboardFindingKind.OVERVIEW -> DashboardFindingContentCopy.DashboardOwned(
                title = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_TITLE),
                headline = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_HEADLINE),
                detail = UiText.Message(DashboardCopyKey.FINDING_OVERVIEW_DETAIL),
            )
        },
    )

    fun overviewChromeCopy(
        versionName: String,
        versionCode: Long,
        formattedBuildTimeUtc: String,
    ): DashboardOverviewChromeCopy = DashboardOverviewChromeCopy(
        versionLabel = UiText.Message(
            DashboardCopyKey.VERSION_LABEL,
            listOf(TextArg.Literal(versionName), TextArg.Literal(versionCode.toString())),
        ),
        buildTimeLabel = UiText.Message(
            DashboardCopyKey.BUILD_TIME_UTC,
            listOf(TextArg.Literal(formattedBuildTimeUtc)),
        ),
        exportHint = UiText.Message(DashboardCopyKey.EXPORT_REPORT_HINT),
    )

    fun loadingCopy(completed: Int, total: Int): DashboardLoadingCopy = DashboardLoadingCopy(
        title = UiText.Message(DashboardCopyKey.LOADING_TITLE),
        summary = UiText.Message(
            DashboardCopyKey.LOADING_SUMMARY,
            listOf(TextArg.Count(completed.toLong()), TextArg.Count(total.toLong())),
        ),
    )

    fun detectorSectionCopy(count: Int): DashboardDetectorSectionCopy = DashboardDetectorSectionCopy(
        title = UiText.Message(DashboardCopyKey.DETECTORS_SECTION_TITLE),
        count = UiText.Message(
            DashboardCopyKey.DETECTORS_COUNT,
            listOf(TextArg.Count(count.toLong())),
        ),
    )

    fun reportSavedCopy(): UiText = UiText.Message(DashboardCopyKey.REPORT_SAVED)

    fun reportSaveFailedCopy(errorMessage: String?): UiText =
        if (errorMessage.isNullOrBlank()) {
            UiText.Message(DashboardCopyKey.REPORT_SAVE_FAILED_UNKNOWN)
        } else {
            UiText.Message(
                DashboardCopyKey.REPORT_SAVE_FAILED,
                listOf(TextArg.Literal(errorMessage)),
            )
        }

    private fun detectorDetailCopy(copy: DetectorHeadlineCopy): List<UiText> =
        copy.findingDetail?.let(::listOf) ?: copy.summaryParagraphs

    private fun summaryCopy(verdict: OverviewVerdict, focusTitles: List<UiText>): UiText {
        val focus: UiText = when (focusTitles.size) {
            0 -> UiText.Literal("")
            1 -> focusTitles.first()
            else -> UiText.Message(
                DashboardCopyKey.FOCUS_PAIR,
                listOf(TextArg.Nested(focusTitles[0]), TextArg.Nested(focusTitles[1])),
            )
        }
        return when (verdict) {
            OverviewVerdict.DANGER -> UiText.Message(
                DashboardCopyKey.SUMMARY_DANGER,
                listOf(TextArg.Nested(focus)),
            )
            OverviewVerdict.WARNING -> UiText.Message(
                DashboardCopyKey.SUMMARY_WARNING,
                listOf(TextArg.Nested(focus)),
            )
            OverviewVerdict.INFO -> UiText.Message(
                DashboardCopyKey.SUMMARY_INFO,
                listOf(TextArg.Nested(focus)),
            )
            OverviewVerdict.READY -> UiText.Message(DashboardCopyKey.SUMMARY_READY)
            OverviewVerdict.PENDING -> UiText.Message(DashboardCopyKey.SUMMARY_PENDING)
            OverviewVerdict.OK -> UiText.Message(DashboardCopyKey.SUMMARY_OK)
        }
    }

    private fun metricCopy(metric: DashboardOverviewMetricModel): DashboardMetricCopy =
        DashboardMetricCopy(
            metric = metric.metric,
            value = metric.value,
            isHighlighted = metric.isHighlighted,
            label = UiText.Message(
                when (metric.metric) {
                    DashboardOverviewMetric.DANGER -> DashboardCopyKey.METRIC_DANGER
                    DashboardOverviewMetric.WARNING -> DashboardCopyKey.METRIC_WARNING
                    DashboardOverviewMetric.READY -> DashboardCopyKey.METRIC_READY
                    DashboardOverviewMetric.PENDING -> DashboardCopyKey.METRIC_PENDING
                },
            ),
        )

    private fun titleCopy(
        titleDescribesCompletedScan: Boolean,
        scanDurationMillis: Long?,
        scanCompletedAtEpochMillis: Long?,
    ): UiText {
        if (!titleDescribesCompletedScan) {
            return UiText.Message(DashboardCopyKey.SECURITY_OVERVIEW)
        }
        val completedAt = requireNotNull(scanCompletedAtEpochMillis) {
            "Completed scan title requires scanCompletedAtEpochMillis"
        }
        val duration = requireNotNull(scanDurationMillis) {
            "Completed scan title requires scanDurationMillis"
        }
        return UiText.Message(
            DashboardCopyKey.SCAN_COMPLETED_TITLE,
            listOf(
                TextArg.Literal(formatScanTime(completedAt)),
                TextArg.Nested(durationCopy(duration)),
            ),
        )
    }

    private fun durationCopy(durationMillis: Long): UiText {
        val value = when {
            durationMillis < 1_000L -> durationMillis.toString()
            durationMillis < 10_000L -> String.format(Locale.US, "%.1f", durationMillis / 1_000f)
            else -> ((durationMillis + 500L) / 1_000L).toString()
        }
        return if (durationMillis < 1_000L) {
            UiText.Message(DashboardCopyKey.DURATION_MS, listOf(TextArg.Literal(value)))
        } else {
            UiText.Message(DashboardCopyKey.DURATION_SECONDS, listOf(TextArg.Literal(value)))
        }
    }

    private fun formatScanTime(epochMillis: Long): String {
        val formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.US)
        return Instant.ofEpochMilli(epochMillis)
            .atZone(ZoneId.systemDefault())
            .format(formatter)
    }
}
