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
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Timer
import androidx.compose.material.icons.rounded.ArrowForward
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.CheckCircleOutline
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.TipsAndUpdates
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.components.DuckPanel
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import io.github.xiaotong6666.uihelper.mode.UiMode
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.ui.LocalAppBuildInfo
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.presentation.formatBuildTimeUtc
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyMapper
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardMetricCopy
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewMetric
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewModel
import com.eltavine.duckdetector.features.dashboard.presentation.model.OverviewVerdict
import com.eltavine.duckdetector.features.dashboard.ui.copy.DashboardOwnedCopy
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveStatusHeroCard
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveTonalButton
import io.github.xiaotong6666.uihelper.glasmio.GlasmioCardRow
import io.github.xiaotong6666.uihelper.adaptive.StatusHeroTone
import io.github.xiaotong6666.uihelper.adaptive.adaptiveValue

@Composable
internal fun DashboardOverviewCard(
    model: DashboardOverviewModel,
    onExportReport: () -> Unit,
    onRescan: () -> Unit,
) = DashboardOwnedCopy {
    val palette = DuckTheme.palette
    val buildInfo = LocalAppBuildInfo.current
    val copy = model.copy
    val chromeCopy = DashboardCopyMapper.overviewChromeCopy(
        versionName = buildInfo.versionName,
        versionCode = buildInfo.versionCode.toLong(),
        formattedBuildTimeUtc = formatBuildTimeUtc(buildInfo.buildTimeUtc),
    )
    val versionLabel = chromeCopy.versionLabel.resolve()
    val buildTimeLabel = chromeCopy.buildTimeLabel.resolve()
    val exportHint = chromeCopy.exportHint.resolve()
    // Drive tone, icon, and accent directly from OverviewVerdict rather than model.status so
    // DetectorStatus.<init> interception cannot recolor a DANGER/WARNING hero green.
    val heroTone = when (model.verdict) {
        OverviewVerdict.DANGER -> StatusHeroTone.Danger
        OverviewVerdict.WARNING -> StatusHeroTone.Warning
        OverviewVerdict.OK -> StatusHeroTone.Success
        OverviewVerdict.INFO,
        OverviewVerdict.READY,
        OverviewVerdict.PENDING -> StatusHeroTone.Neutral
    }
    val heroIcon = when (model.verdict) {
        OverviewVerdict.DANGER -> Icons.Rounded.ErrorOutline
        OverviewVerdict.WARNING -> Icons.Rounded.WarningAmber
        OverviewVerdict.OK -> Icons.Rounded.CheckCircleOutline
        OverviewVerdict.INFO,
        OverviewVerdict.READY,
        OverviewVerdict.PENDING -> Icons.Rounded.Info
    }
    val glasmioIcon = when (model.verdict) {
        OverviewVerdict.DANGER -> Icons.Rounded.GppBad
        OverviewVerdict.WARNING -> Icons.Rounded.Warning
        OverviewVerdict.OK -> Icons.Rounded.Verified
        OverviewVerdict.INFO -> Icons.Rounded.ErrorOutline
        OverviewVerdict.READY,
        OverviewVerdict.PENDING -> Icons.Rounded.TipsAndUpdates
    }
    val accentColor = when (model.verdict) {
        OverviewVerdict.DANGER -> palette.critical
        OverviewVerdict.WARNING -> palette.caution
        OverviewVerdict.OK -> palette.positive
        OverviewVerdict.INFO -> palette.critical
        OverviewVerdict.READY,
        OverviewVerdict.PENDING -> palette.neutral
    }
    val fluent = LocalUiMode.current == UiMode.Fluent
    val title = copy.headline.resolve()
    val summary = copy.summary.resolve()
    Column(verticalArrangement = Arrangement.spacedBy(if (fluent) 8.dp else 12.dp)) {
        AdaptiveStatusHeroCard(
            title = title,
            summary = summary,
            icon = heroIcon,
            tone = heroTone,
            accentColor = accentColor,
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
                ReportHeroAction(contentColor = contentColor, exportHint = exportHint)
            },
            glasmioIcon = glasmioIcon,
            glasmioActionContent = {
                GlasmioCardRow(
                    title = exportHint,
                    leading = {
                        DuckIcon(Icons.Rounded.FileDownload, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.primary)
                    },
                    showDisclosure = true,
                )
            },
        )
        DuckPanel(
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(if (fluent) 10.dp else 12.dp),
        ) {
            OverviewTitle(model, chromeCopy.rescan.resolve(), onRescan)
            DetectorHairline()
            OverviewMetrics(metrics = copy.metrics)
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
private fun ReportHeroAction(contentColor: Color, exportHint: String) {
    if (LocalUiMode.current == UiMode.Fluent) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            DuckIcon(
                imageVector = Icons.Rounded.FileDownload,
                contentDescription = null,
                modifier = Modifier.size(16.dp),
                tint = contentColor,
            )
            WrapSafeText(
                text = exportHint,
                modifier = Modifier.weight(1f),
                style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                color = contentColor,
            )
            DuckIcon(
                imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                contentDescription = null,
                modifier = Modifier.size(16.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }
    val endDividerPadding = adaptiveValue(material = 16.dp, miuix = 108.dp)
    val endContentPadding = adaptiveValue(material = 16.dp, miuix = 106.dp)
    Box(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .drawBehind {
                    val startX = 20.dp.toPx()
                    val endX = size.width - endDividerPadding.toPx()
                    drawLine(
                        color = contentColor.copy(alpha = 0.16f),
                        start = Offset(startX, 0f),
                        end = Offset(endX.coerceAtLeast(startX), 0f),
                        strokeWidth = 1f,
                    )
                }
                .padding(
                    start = 16.dp,
                    end = endContentPadding,
                    top = 8.dp,
                    bottom = 8.dp,
                ),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            DuckIcon(
                Icons.Rounded.FileDownload,
                contentDescription = null,
                modifier = Modifier.size(19.dp),
                tint = contentColor,
            )
            WrapSafeText(
                text = exportHint,
                modifier = Modifier.weight(1f),
                style = DuckTypography.ReportAction,
                color = contentColor,
            )
            AdaptiveContent(
                material = {
                    DuckIcon(
                        Icons.Rounded.ArrowForward,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                        tint = contentColor.copy(alpha = 0.78f),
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
private fun OverviewTitle(model: DashboardOverviewModel, rescanLabel: String, onRescan: () -> Unit) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        if (model.showTitleIcon) {
            DuckIcon(
                imageVector = Icons.Outlined.Timer,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(14.dp),
            )
        }
        WrapSafeText(
            text = model.copy.title.resolve(),
            modifier = Modifier.weight(1f),
            style = DuckTypography.Footnote,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        AdaptiveTonalButton(onClick = onRescan) {
            DuckIcon(Icons.Rounded.Refresh, null, Modifier.size(18.dp))
            WrapSafeText(text = rescanLabel, modifier = Modifier.padding(start = 6.dp))
        }
    }
}

@Composable
private fun OverviewMetrics(
    metrics: List<DashboardMetricCopy>,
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
    metric: DashboardMetricCopy,
    modifier: Modifier = Modifier,
) {
    val palette = DuckTheme.palette
    val dotColor = when (metric.metric) {
        DashboardOverviewMetric.DANGER -> if (metric.isHighlighted) palette.critical else palette.positive
        DashboardOverviewMetric.WARNING -> if (metric.isHighlighted) palette.caution else palette.positive
        DashboardOverviewMetric.READY -> if (metric.isHighlighted) palette.positive else palette.neutral
        DashboardOverviewMetric.PENDING -> if (metric.isHighlighted) palette.neutral else palette.positive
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
                text = metric.label.resolve(),
                style = DuckTypography.PanelCaption,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
