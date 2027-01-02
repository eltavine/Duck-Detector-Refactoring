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

package com.eltavine.duckdetector.features.dashboard.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.DomainVerdict
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyMapper
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardFindingCopy
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardOverviewCopy
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/** The counts the overview shows, in the order it shows them. */
enum class DashboardOverviewMetric(val label: String) {
    DANGER("Danger"),
    WARNING("Warning"),
    READY("Ready"),
    PENDING("Pending"),
}

data class DashboardOverviewMetricModel(
    val metric: DashboardOverviewMetric,
    val value: String,
    val isHighlighted: Boolean = false,
) {
    val label: String get() = metric.label
}

/** The overall outcome that [DashboardOverviewModel.headline] describes in words. */
enum class OverviewVerdict(
    val englishHeadline: String,
    val severity: DetectionSeverity,
    val infoKind: InfoKind? = null,
) {
    DANGER("Danger", DetectionSeverity.DANGER),
    WARNING("Warning", DetectionSeverity.WARNING),
    INFO("Info", DetectionSeverity.INFO, InfoKind.ERROR),
    READY("Ready", DetectionSeverity.INFO, InfoKind.SUPPORT),
    PENDING("Pending", DetectionSeverity.INFO, InfoKind.SUPPORT),
    OK("OK", DetectionSeverity.ALL_CLEAR),
}

data class DashboardOverviewModel(
    val title: String,
    val headline: String,
    val summary: String,
    val status: DetectorStatus,
    val metrics: List<DashboardOverviewMetricModel>,
    val verdict: OverviewVerdict,
    val pendingDetectorIds: Set<DetectorId> = emptySet(),
    val focusTitles: List<String> = emptyList(),
    /**
     * Typed focus titles aligned with [focusTitles]: the detector's published title when available,
     * otherwise its canonical title as an explicit literal fallback.
     */
    val focusTitleCopies: List<UiText> = focusTitles.map { UiText.Literal(it) },
    val scanDurationMillis: Long? = null,
    val scanCompletedAtEpochMillis: Long? = null,
    /** True when [title] reports the completion time and duration of a finished scan. */
    val titleDescribesCompletedScan: Boolean,
    val showTitleIcon: Boolean = false,
    /** Typed, locale-independent copy for the overview surface; canonical fields stay for export. */
    val copy: DashboardOverviewCopy = DashboardCopyMapper.overviewCopy(
        verdict = verdict,
        focusTitles = focusTitleCopies,
        metrics = metrics,
        titleDescribesCompletedScan = titleDescribesCompletedScan,
        scanDurationMillis = scanDurationMillis,
        scanCompletedAtEpochMillis = scanCompletedAtEpochMillis,
    ),
)

data class DashboardFindingModel(
    val detectorId: DetectorId? = null,
    val detectorTitle: String,
    val headline: String,
    val detail: String,
    val status: DetectorStatus,
    val kind: DashboardFindingKind = DashboardFindingKind.DETECTOR,
    val displaySeverity: DetectionSeverity = status.severity,
    val displayInfoKind: InfoKind? = status.infoKind,
    /** Typed headline published by the detector; null when its card has not wired the contract. */
    val detectorCopy: DetectorHeadlineCopy? = null,
    /** Typed copy for the row's dashboard-owned label and its typed or detector-sourced route. */
    val copy: DashboardFindingCopy = DashboardCopyMapper.findingCopy(
        kind = kind,
        detectorTitle = detectorTitle,
        headline = headline,
        detail = detail,
        displaySeverity = displaySeverity,
        detectorCopy = detectorCopy,
    ),
)

enum class DashboardFindingKind {
    DETECTOR,
    SCAN_STATUS,
    OVERVIEW,
}

data class DashboardUiState(
    val overview: DashboardOverviewModel,
    val topFindings: List<DashboardFindingModel>,
    /** Detector cards in display order: most severe first, then by title. */
    val cardOrder: List<DetectorId>,
    val isLoading: Boolean,
    val completedCount: Int = 0,
)

fun buildDashboardOverview(
    contributions: List<DetectorSummary>,
    scanDurationMillis: Long? = null,
    scanCompletedAtEpochMillis: Long? = null,
): DashboardOverviewModel {
    val pending = contributions.filterNot { it.ready }
    val pendingCount = pending.size
    val readyCount = contributions.size - pendingCount
    val dangerCount = contributions.count { it.effectiveSeverity() == DetectionSeverity.DANGER }
    val warningCount = contributions.count { it.effectiveSeverity() == DetectionSeverity.WARNING }
    val infoErrorCount = contributions.count {
        it.effectiveSeverity() == DetectionSeverity.INFO && it.effectiveInfoKind() == InfoKind.ERROR
    }

    val focus = prioritizedContributions(contributions).take(2)
    val focusTitles = focus.map { it.title }
    val focusTitleCopies = focus.map { it.typedCopy?.title ?: UiText.Literal(it.title) }

    val verdict = when {
        dangerCount > 0 -> OverviewVerdict.DANGER
        warningCount > 0 -> OverviewVerdict.WARNING
        infoErrorCount > 0 -> OverviewVerdict.INFO
        readyCount == 0 -> OverviewVerdict.READY
        pendingCount > 0 -> OverviewVerdict.PENDING
        else -> OverviewVerdict.OK
    }

    val summary = when (verdict) {
        OverviewVerdict.DANGER -> "Start with ${focusTitles.joinToString(separator = " and ")}."
        OverviewVerdict.WARNING -> "Review ${focusTitles.joinToString(separator = " and ")} next."
        OverviewVerdict.INFO -> "${focusTitles.joinToString(separator = " and ")} need more context before treating results as clean."
        OverviewVerdict.READY -> "Detector cards will populate as local checks complete."
        OverviewVerdict.PENDING -> "Additional modules are still collecting their local evidence."
        OverviewVerdict.OK -> "Use the detector cards below to inspect local evidence in detail."
    }

    val titleDescribesCompletedScan =
        scanDurationMillis != null && scanCompletedAtEpochMillis != null && pendingCount == 0

    return DashboardOverviewModel(
        title = if (titleDescribesCompletedScan) {
            "Scanned at ${formatDetectedTimeLocal(requireNotNull(scanCompletedAtEpochMillis))}\nTotal time ${formatScanDuration(requireNotNull(scanDurationMillis))}"
        } else {
            "Security overview"
        },
        headline = verdict.englishHeadline,
        summary = summary,
        status = DetectorStatus(verdict.severity, verdict.infoKind),
        verdict = verdict,
        pendingDetectorIds = pending.mapTo(mutableSetOf()) { it.id },
        focusTitles = focusTitles,
        focusTitleCopies = focusTitleCopies,
        scanDurationMillis = scanDurationMillis,
        scanCompletedAtEpochMillis = scanCompletedAtEpochMillis,
        titleDescribesCompletedScan = titleDescribesCompletedScan,
        metrics = listOf(
            DashboardOverviewMetricModel(
                metric = DashboardOverviewMetric.DANGER,
                value = dangerCount.toString(),
                isHighlighted = dangerCount > 0,
            ),
            DashboardOverviewMetricModel(
                metric = DashboardOverviewMetric.WARNING,
                value = warningCount.toString(),
                isHighlighted = warningCount > 0,
            ),
            DashboardOverviewMetricModel(
                metric = DashboardOverviewMetric.READY,
                value = readyCount.toString(),
                isHighlighted = readyCount > 0,
            ),
            DashboardOverviewMetricModel(
                metric = DashboardOverviewMetric.PENDING,
                value = pendingCount.toString(),
                isHighlighted = pendingCount > 0,
            ),
        ),
        showTitleIcon = scanDurationMillis != null && pendingCount == 0,
    )
}

/** Only check the three visible summary cards once their loading overlay is gone. */
fun DashboardUiState.enforceVerdictConsistency(summaries: List<DetectorSummary>, onMismatch: () -> Nothing) {
    if (isLoading || summaries.isEmpty()) return

    val danger = summaries.count { it.effectiveSeverity() == DetectionSeverity.DANGER }
    val warning = summaries.count { it.effectiveSeverity() == DetectionSeverity.WARNING }
    val errors = summaries.count { it.effectiveInfoKind() == InfoKind.ERROR }
    val expected = when {
        danger > 0 -> OverviewVerdict.DANGER
        warning > 0 -> OverviewVerdict.WARNING
        errors > 0 -> OverviewVerdict.INFO
        else -> OverviewVerdict.OK
    }
    if (overview.verdict != expected || overview.status.severity != expected.severity ||
        overview.status.infoKind != expected.infoKind
    ) onMismatch()

    val counts = intArrayOf(danger, warning, summaries.size, 0)
    if (overview.metrics.size != counts.size) onMismatch()
    overview.metrics.forEachIndexed { index, metric ->
        val count = counts[index]
        if (metric.metric != DashboardOverviewMetric.entries[index] ||
            metric.value != count.toString() || metric.isHighlighted != (count > 0)
        ) onMismatch()
    }

    val sources = topContributions(summaries)
    if (topFindings.size != maxOf(1, sources.size)) onMismatch()
    topFindings.forEachIndexed { index, finding ->
        val source = sources.getOrNull(index)
        val severity = source?.effectiveSeverity() ?: DetectionSeverity.ALL_CLEAR
        val kind = source?.effectiveInfoKind()
        val type = if (source == null) DashboardFindingKind.OVERVIEW else DashboardFindingKind.DETECTOR
        if (finding.kind != type || finding.detectorId != source?.id ||
            finding.displaySeverity != severity || finding.status.severity != severity ||
            finding.displayInfoKind != kind || finding.status.infoKind != kind
        ) onMismatch()
    }
}

private fun formatDetectedTimeLocal(epochMillis: Long): String {
    val formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.US)
    return Instant.ofEpochMilli(epochMillis)
        .atZone(ZoneId.systemDefault())
        .format(formatter)
}

private fun formatScanDuration(
    durationMillis: Long,
): String {
    return when {
        durationMillis < 1_000L -> "${durationMillis}ms"
        durationMillis < 10_000L -> String.format(Locale.US, "%.1fs", durationMillis / 1_000f)
        else -> "${(durationMillis + 500L) / 1_000L}s"
    }
}

private fun topContributions(contributions: List<DetectorSummary>): List<DetectorSummary> =
    prioritizedContributions(contributions).take(3).filter {
        when (it.effectiveSeverity()) {
            DetectionSeverity.DANGER, DetectionSeverity.WARNING -> true
            DetectionSeverity.INFO -> it.effectiveInfoKind() == InfoKind.ERROR
            DetectionSeverity.ALL_CLEAR -> false
        }
    }

fun buildDashboardFindings(
    contributions: List<DetectorSummary>,
): List<DashboardFindingModel> {
    val attentionFindings = topContributions(contributions)
    if (attentionFindings.isNotEmpty()) {
        return attentionFindings.map { contribution ->
            DashboardFindingModel(
                detectorId = contribution.id,
                detectorTitle = contribution.title,
                headline = contribution.headline,
                detail = contribution.findingDetail ?: contribution.summary,
                status = contribution.status,
                displaySeverity = contribution.effectiveSeverity(),
                displayInfoKind = contribution.effectiveInfoKind(),
                detectorCopy = contribution.typedCopy,
            )
        }
    }

    if (contributions.any { !it.ready }) {
        return listOf(
            DashboardFindingModel(
                detectorTitle = "Scan status",
                headline = "Waiting for detector evidence",
                detail = "Detector cards will expand as modules finish collecting local evidence.",
                status = DetectorStatus.info(InfoKind.SUPPORT),
                kind = DashboardFindingKind.SCAN_STATUS,
            ),
        )
    }

    return listOf(
        DashboardFindingModel(
            detectorTitle = "Overview",
            headline = "No urgent findings in ready modules",
            detail = "Open detector cards below to review detailed local evidence and secondary checks.",
            status = DetectorStatus.allClear(),
            kind = DashboardFindingKind.OVERVIEW,
        ),
    )
}

/**
 * Severity used for the dashboard's top cards. The packed domain verdict is a primitive computed
 * from the raw report before presentation, so a `DetectorStatus` constructor hook cannot rewrite
 * it. Detectors without a domain verdict fall back to their published status.
 */
private fun DetectorSummary.effectiveSeverity(): DetectionSeverity =
    DomainVerdict.severity(domainVerdict) ?: status.severity

private fun DetectorSummary.effectiveInfoKind(): InfoKind? =
    if (DomainVerdict.severity(domainVerdict) == null) status.infoKind else DomainVerdict.infoKind(domainVerdict)

private fun prioritizedContributions(
    contributions: List<DetectorSummary>,
): List<DetectorSummary> {
    return contributions.sortedWith(
        compareBy<DetectorSummary> { contribution ->
            detectorPriority(contribution)
        }.thenBy { if (it.ready) 0 else 1 }
            .thenBy { it.title },
    )
}

fun dashboardCardOrder(
    summaries: List<DetectorSummary>,
): List<DetectorId> {
    return summaries.sortedWith(
        compareBy<DetectorSummary> { summary ->
            detectorPriority(summary)
        }.thenBy { summary -> summary.title },
    ).map { it.id }
}

private fun detectorPriority(
    summary: DetectorSummary,
): Int {
    return when (summary.effectiveSeverity()) {
        DetectionSeverity.DANGER -> 0
        DetectionSeverity.WARNING -> 1
        DetectionSeverity.INFO -> if (summary.effectiveInfoKind() == InfoKind.ERROR) 2 else 3
        DetectionSeverity.ALL_CLEAR -> 4
    }
}
