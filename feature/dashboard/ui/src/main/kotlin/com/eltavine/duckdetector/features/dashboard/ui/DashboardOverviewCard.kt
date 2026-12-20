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

package com.eltavine.duckdetector.features.dashboard.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.absolutePadding
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Timer
import androidx.compose.material.icons.rounded.ArrowForward
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.CheckCircleOutline
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.components.DuckPanel
import io.github.xiaotong6666.uihelper.mode.UiMode
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.fluent.FluentControlColors
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.ui.LocalAppBuildInfo
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.core.ui.presentation.formatBuildTimeUtc
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetric
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetricModel
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewModel
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveHorizontalDivider
import com.eltavine.duckdetector.core.ui.presentation.localizeDetectorCopy
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveStatusHeroCard
import io.github.xiaotong6666.uihelper.glasmio.GlasmioCardRow
import io.github.xiaotong6666.uihelper.adaptive.StatusHeroTone
import io.github.xiaotong6666.uihelper.adaptive.adaptiveValue

@Composable
internal fun DashboardOverviewCard(
    model: DashboardOverviewModel,
    onExportReport: () -> Unit,
) {
    val appearance = rememberStatusAppearance(model.status)
    val buildInfo = LocalAppBuildInfo.current
    val versionLabel = stringResource(R.string.dashboard_version_label, buildInfo.versionName, buildInfo.versionCode)
    val buildTimeLabel = stringResource(R.string.dashboard_build_time_utc, formatBuildTimeUtc(buildInfo.buildTimeUtc))
    val tone = model.status.severity
    val heroTone = when (tone) {
        DetectionSeverity.DANGER -> StatusHeroTone.Danger
        DetectionSeverity.WARNING -> StatusHeroTone.Warning
        DetectionSeverity.ALL_CLEAR -> StatusHeroTone.Success
        DetectionSeverity.INFO -> StatusHeroTone.Neutral
    }
    val glass = LocalUiMode.current == UiMode.Glasmio
    val fluent = LocalUiMode.current == UiMode.Fluent
    val title = dashboardOverviewHeadline(model)
    val summary = dashboardOverviewSummary(model)
    Column(verticalArrangement = Arrangement.spacedBy(if (fluent) 6.dp else 12.dp)) {
        AdaptiveStatusHeroCard(
            title = if (glass) localizeDetectorCopy(title) else title,
            summary = if (glass) localizeDetectorCopy(summary) else summary,
            icon = when (tone) {
                DetectionSeverity.DANGER -> Icons.Rounded.ErrorOutline
                DetectionSeverity.WARNING -> Icons.Rounded.WarningAmber
                DetectionSeverity.ALL_CLEAR -> Icons.Rounded.CheckCircleOutline
                DetectionSeverity.INFO -> Icons.Rounded.Info
            },
            tone = heroTone,
            accentColor = appearance.iconTint,
            miuixMetaContentEndPadding = 16.dp,
            onClick = onExportReport,
            metaContent = { contentColor ->
                ReportHeroMetadata(
                    versionLabel = versionLabel,
                    buildTimeLabel = buildTimeLabel,
                    contentColor = contentColor,
                )
            },
            actionContent = { contentColor ->
                ReportHeroAction(contentColor = contentColor)
            },
            glasmioIcon = appearance.icon,
            glasmioActionContent = {
                GlasmioCardRow(
                    title = stringResource(R.string.dashboard_export_report_hint),
                    leading = {
                        DuckIcon(Icons.Rounded.FileDownload, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.primary)
                    },
                    showDisclosure = true,
                )
            },
        )
        DuckPanel(
            contentPadding = PaddingValues(if (fluent) 12.dp else 16.dp),
            verticalArrangement = Arrangement.spacedBy(if (fluent) 8.dp else 12.dp),
        ) {
            OverviewTitle(model = model)
            DetectorHairline()
            OverviewMetrics(metrics = model.metrics)
        }
    }
}

@Composable
private fun ReportHeroMetadata(
    versionLabel: String,
    buildTimeLabel: String,
    contentColor: Color,
    modifier: Modifier = Modifier,
) {
    val isFluent = LocalUiMode.current == UiMode.Fluent
    val versionTint = if (isFluent) MaterialTheme.colorScheme.onSurfaceVariant else contentColor.copy(alpha = 0.82f)
    val timeTint = if (isFluent) MaterialTheme.colorScheme.onSurfaceVariant else contentColor.copy(alpha = 0.72f)
    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(5.dp)) {
        ReportMetaLine(icon = Icons.Rounded.Badge, label = versionLabel, color = versionTint)
        ReportMetaLine(icon = Icons.Rounded.Schedule, label = buildTimeLabel, color = timeTint)
    }
}

@Composable
private fun ReportHeroAction(contentColor: Color) {
    val isFluent = LocalUiMode.current == UiMode.Fluent
    val endDividerPadding = adaptiveValue(material = 16.dp, miuix = 108.dp)
    val endContentPadding = adaptiveValue(material = 16.dp, miuix = 106.dp)
    val actionTint = if (isFluent) MaterialTheme.colorScheme.onSurfaceVariant else contentColor
    val arrowTint = if (isFluent) FluentControlColors.tertiaryText else contentColor.copy(alpha = 0.78f)
    Box(modifier = Modifier.fillMaxWidth()) {
        if (isFluent) {
            AdaptiveHorizontalDivider(modifier = Modifier.absolutePadding(left = 14.dp, right = endDividerPadding))
        }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = if (isFluent) 40.dp else 48.dp)
                .then(
                    if (isFluent) Modifier else Modifier.drawBehind {
                        val startX = 20.dp.toPx()
                        val endX = size.width - endDividerPadding.toPx()
                        drawLine(
                            color = contentColor.copy(alpha = 0.16f),
                            start = Offset(startX, 0f),
                            end = Offset(endX.coerceAtLeast(startX), 0f),
                            strokeWidth = 1f,
                        )
                    },
                )
                .padding(
                    start = if (isFluent) 12.dp else 16.dp,
                    end = endContentPadding,
                    top = if (isFluent) 6.dp else 8.dp,
                    bottom = if (isFluent) 6.dp else 8.dp,
                ),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(if (isFluent) 8.dp else 10.dp),
        ) {
            DuckIcon(
                Icons.Rounded.FileDownload,
                contentDescription = null,
                modifier = Modifier.size(if (isFluent) 16.dp else 19.dp),
                tint = actionTint,
            )
            WrapSafeText(
                text = stringResource(R.string.dashboard_export_report_hint),
                modifier = Modifier.weight(1f),
                style = if (isFluent) MaterialTheme.typography.bodySmall else DuckTypography.ReportAction,
                color = actionTint,
            )
            AdaptiveContent(
                material = {
                    DuckIcon(
                        Icons.Rounded.ArrowForward,
                        contentDescription = null,
                        modifier = Modifier.size(if (isFluent) 15.dp else 18.dp),
                        tint = arrowTint,
                    )
                },
                miuix = {},
            )
        }
    }
}

@Composable
private fun ReportMetaLine(icon: androidx.compose.ui.graphics.vector.ImageVector, label: String, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        DuckIcon(icon, contentDescription = null, modifier = Modifier.size(14.dp), tint = color)
        WrapSafeText(
            text = label,
            modifier = Modifier.weight(1f),
            style = DuckTypography.ReportMeta,
            color = color,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** The title is one line, or the scan's completion time over its duration. */
@Composable
private fun OverviewTitle(model: DashboardOverviewModel) {
    val lines = dashboardOverviewTitle(model).lines().filter { it.isNotBlank() }
    Row(
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (model.showTitleIcon) {
            DuckIcon(
                imageVector = Icons.Outlined.Timer,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier
                    .padding(top = 2.dp)
                    .size(14.dp),
            )
        }
        WrapSafeText(
            text = lines.joinToString(separator = " · "),
            style = DuckTypography.Footnote,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun OverviewMetrics(
    metrics: List<DashboardOverviewMetricModel>,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(IntrinsicSize.Min),
    ) {
        metrics.forEach { metric ->
            OverviewMetric(metric = metric, modifier = Modifier.weight(1f))
        }
    }
}

@Composable
private fun OverviewMetric(
    metric: DashboardOverviewMetricModel,
    modifier: Modifier = Modifier,
) {
    val palette = DuckTheme.palette
    val dotColor = when (metric.metric) {
        DashboardOverviewMetric.DANGER -> palette.critical
        DashboardOverviewMetric.WARNING -> palette.caution
        DashboardOverviewMetric.READY -> palette.positive
        DashboardOverviewMetric.PENDING -> palette.neutral
    }
    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        WrapSafeText(
            text = metric.value,
            style = DuckTypography.MetricNumeral,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .background(color = dotColor, shape = CircleShape),
            )
            WrapSafeText(
                text = dashboardMetricLabel(metric.metric),
                style = DuckTypography.PanelCaption,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
