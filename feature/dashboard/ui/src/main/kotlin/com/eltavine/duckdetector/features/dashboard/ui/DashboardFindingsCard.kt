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
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedListItem
import androidx.compose.runtime.Composable
import com.eltavine.duckdetector.core.ui.presentation.localizeDetectorCopy
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.components.DuckPanel
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.ui.components.AdaptiveSeverityTag
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardFindingModel
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.glasmio.GlasmioCardRow
import io.github.xiaotong6666.uihelper.glasmio.GlasmioContentGroup

private val FindingInset = 16.dp
private const val FINDING_DETAIL_MAX_LINES = 3

@Composable
internal fun DashboardFindingsCard(
    findings: List<DashboardFindingModel>,
    onFindingClick: (DashboardFindingModel) -> Unit,
) {
    AdaptiveContent(
        glasmio = {
            if (findings.isNotEmpty()) GlasmioContentGroup {
                findings.forEachIndexed { index, finding ->
                    GlasmioCardRow(
                        eyebrow = localizeDetectorCopy(dashboardFindingTitle(finding)),
                        title = localizeDetectorCopy(dashboardFindingHeadline(finding)),
                        subtitle = localizeDetectorCopy(dashboardFindingDetail(finding)),
                        onClick = finding.detectorId?.let { { onFindingClick(finding) } },
                        showTopSeparator = index > 0,
                        showDisclosure = finding.detectorId != null,
                        trailing = {
                            AdaptiveSeverityTag(status = finding.status, label = findingSeverityLabel(finding))
                        },
                    )
                }
            }
        },
        material = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(ListItemDefaults.SegmentedGap),
            ) {
                findings.forEachIndexed { index, finding ->
                    val baseShapes = ListItemDefaults.segmentedShapes(index, findings.size)
                    val shapes = if (findings.size == 1) {
                        baseShapes.copy(shape = MaterialTheme.shapes.large)
                    } else {
                        baseShapes
                    }
                    val colors = ListItemDefaults.segmentedColors(
                        containerColor = MaterialTheme.colorScheme.surfaceBright,
                        disabledContainerColor = MaterialTheme.colorScheme.surfaceBright,
                        supportingContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    val contentPadding = androidx.compose.foundation.layout.PaddingValues(
                        horizontal = 16.dp,
                        vertical = 16.dp,
                    )
                    if (finding.detectorId != null) {
                        SegmentedListItem(
                            onClick = { onFindingClick(finding) },
                            modifier = Modifier.fillMaxWidth(),
                            shapes = shapes,
                            colors = colors,
                            contentPadding = contentPadding,
                            content = {
                                DashboardFindingContent(finding = finding)
                            },
                        )
                    } else {
                        SegmentedListItem(
                            modifier = Modifier.fillMaxWidth(),
                            shapes = shapes,
                            colors = colors,
                            contentPadding = contentPadding,
                            content = {
                                DashboardFindingContent(finding = finding)
                            },
                        )
                    }
                }
            }
        },
        fluent = {
            if (findings.isNotEmpty()) {
                DuckPanel {
                    findings.forEachIndexed { index, finding ->
                        val interactionSource = remember(finding) { MutableInteractionSource() }
                        val pressed by interactionSource.collectIsPressedAsState()
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(
                                    if (pressed && finding.detectorId != null) {
                                        MaterialTheme.colorScheme.onSurface.copy(alpha = 0.04f)
                                    } else {
                                        Color.Transparent
                                    },
                                )
                                .then(
                                    if (finding.detectorId != null) {
                                        Modifier.clickable(
                                            interactionSource = interactionSource,
                                            indication = null,
                                            onClick = { onFindingClick(finding) },
                                        )
                                    } else {
                                        Modifier
                                    },
                                )
                                .padding(horizontal = 12.dp, vertical = 11.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            DashboardFindingContent(finding = finding)
                        }
                        if (index < findings.lastIndex) {
                            androidx.compose.material3.HorizontalDivider(
                                thickness = 0.6.dp,
                                color = DuckTheme.palette.separator,
                            )
                        }
                    }
                }
            }
        },
        miuix = {
            DuckPanel {
                findings.forEachIndexed { index, finding ->
                    DashboardFindingRow(
                        finding = finding,
                        onClick = if (finding.detectorId != null) {
                            { onFindingClick(finding) }
                        } else {
                            null
                        },
                    )
                    if (index < findings.lastIndex) {
                        DetectorHairline(
                            modifier = Modifier.padding(end = FindingInset),
                            startInset = FindingInset,
                        )
                    }
                }
            }
        },
    )
}

@Composable
private fun DashboardFindingRow(
    finding: DashboardFindingModel,
    onClick: (() -> Unit)?,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (onClick != null) {
                    Modifier.clickable(onClick = onClick)
                } else {
                    Modifier
                },
            )
            .padding(horizontal = FindingInset, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        DashboardFindingContent(finding = finding)
    }
}

@Composable
private fun DashboardFindingContent(
    finding: DashboardFindingModel,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            WrapSafeText(
                text = dashboardFindingTitle(finding),
                modifier = Modifier.weight(1f),
                style = DuckTypography.FindingEyebrow,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            AdaptiveSeverityTag(
                status = finding.status,
                label = findingSeverityLabel(finding),
            )
        }
        WrapSafeText(
            text = dashboardFindingHeadline(finding),
            modifier = Modifier.fillMaxWidth(),
            style = DuckTypography.PanelTitle,
            color = MaterialTheme.colorScheme.onSurface,
        )
        // The full evidence stays in the detector's card; a finding only points to it.
        WrapSafeText(
            text = dashboardFindingDetail(finding),
            modifier = Modifier.fillMaxWidth(),
            style = DuckTypography.PanelSupporting,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = FINDING_DETAIL_MAX_LINES,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun findingSeverityLabel(
    finding: DashboardFindingModel,
): String {
    return when (finding.status.severity) {
        DetectionSeverity.DANGER -> stringResource(R.string.dashboard_severity_high)
        DetectionSeverity.WARNING -> stringResource(R.string.dashboard_severity_medium)
        DetectionSeverity.INFO -> stringResource(R.string.dashboard_severity_check)
        DetectionSeverity.ALL_CLEAR -> stringResource(R.string.dashboard_severity_clear)
    }
}
