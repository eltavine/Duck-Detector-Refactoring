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

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedListItem
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.components.DuckPanel
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.ui.components.AdaptiveSeverityTag
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardFindingContentCopy
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardFindingCopy
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardFindingModel
import com.eltavine.duckdetector.features.dashboard.ui.copy.DashboardOwnedCopy
import com.eltavine.duckdetector.features.dashboard.ui.copy.DetectorSourceLegacyScope
import com.eltavine.duckdetector.features.dashboard.ui.copy.LegacyDetectorSourceText
import com.eltavine.duckdetector.features.dashboard.ui.copy.legacyDetectorSourceText
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.fluent.FluentGroupedListRow
import io.github.xiaotong6666.uihelper.fluent.FluentGroupedListSeparator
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
                    GlasmioFindingRow(
                        finding = finding,
                        showTopSeparator = index > 0,
                        onClick = finding.detectorId?.let { { onFindingClick(finding) } },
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
                        FluentGroupedListRow(
                            onClick = finding.detectorId?.let { { onFindingClick(finding) } },
                        ) {
                            DashboardFindingContent(finding = finding)
                        }
                        if (index < findings.lastIndex) {
                            FluentGroupedListSeparator()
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

/**
 * Glasmio renders its own row surface, so the text is chosen here. DETECTOR findings keep the
 * legacy lookup for detector-published strings; dashboard-owned findings resolve typed copy.
 */
@Composable
private fun GlasmioFindingRow(
    finding: DashboardFindingModel,
    showTopSeparator: Boolean,
    onClick: (() -> Unit)?,
) {
    val copy = finding.copy
    val showDisclosure = finding.detectorId != null
    when (val content = copy.content) {
        is DashboardFindingContentCopy.DetectorSourced -> DetectorSourceLegacyScope {
            GlasmioCardRow(
                eyebrow = legacyDetectorSourceText(content.title),
                title = legacyDetectorSourceText(content.headline),
                subtitle = legacyDetectorSourceText(content.detail),
                onClick = onClick,
                showTopSeparator = showTopSeparator,
                showDisclosure = showDisclosure,
                trailing = {
                    DashboardOwnedCopy {
                        DashboardFindingSeverityTag(
                            finding = finding,
                            label = copy.severityLabel.resolve(),
                        )
                    }
                },
            )
        }
        is DashboardFindingContentCopy.DashboardOwned -> DashboardOwnedCopy {
            GlasmioCardRow(
                eyebrow = content.title.resolve(),
                title = content.headline.resolve(),
                subtitle = content.detail.resolve(),
                onClick = onClick,
                showTopSeparator = showTopSeparator,
                showDisclosure = showDisclosure,
                trailing = {
                    DashboardFindingSeverityTag(
                        finding = finding,
                        label = copy.severityLabel.resolve(),
                    )
                },
            )
        }
    }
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

/**
 * Routes each finding row by its typed content source. DETECTOR-sourced text stays outside the
 * dashboard's resolved scope; dashboard-owned findings resolve entirely through its catalog.
 */
@Composable
private fun DashboardFindingContent(finding: DashboardFindingModel) {
    val copy = finding.copy
    when (val content = copy.content) {
        is DashboardFindingContentCopy.DetectorSourced -> DetectorSourceLegacyScope {
            DetectorSourcedFindingContent(
                finding = finding,
                copy = copy,
                content = content,
            )
        }
        is DashboardFindingContentCopy.DashboardOwned -> DashboardOwnedCopy {
            DashboardOwnedFindingContent(
                finding = finding,
                copy = copy,
                content = content,
            )
        }
    }
}

@Composable
private fun DetectorSourcedFindingContent(
    finding: DashboardFindingModel,
    copy: DashboardFindingCopy,
    content: DashboardFindingContentCopy.DetectorSourced,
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
            LegacyDetectorSourceText(
                text = content.title,
                modifier = Modifier.weight(1f),
                style = DuckTypography.FindingEyebrow,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            DashboardOwnedCopy {
                DashboardFindingSeverityTag(
                    finding = finding,
                    label = copy.severityLabel.resolve(),
                )
            }
        }
        LegacyDetectorSourceText(
            text = content.headline,
            modifier = Modifier.fillMaxWidth(),
            style = DuckTypography.PanelTitle,
            color = MaterialTheme.colorScheme.onSurface,
        )
        // The full evidence stays in the detector's card; a finding only points to it.
        LegacyDetectorSourceText(
            text = content.detail,
            modifier = Modifier.fillMaxWidth(),
            style = DuckTypography.PanelSupporting,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = FINDING_DETAIL_MAX_LINES,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun DashboardOwnedFindingContent(
    finding: DashboardFindingModel,
    copy: DashboardFindingCopy,
    content: DashboardFindingContentCopy.DashboardOwned,
) {
    val severityLabel = copy.severityLabel.resolve()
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
                text = content.title.resolve(),
                modifier = Modifier.weight(1f),
                style = DuckTypography.FindingEyebrow,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            DashboardFindingSeverityTag(finding = finding, label = severityLabel)
        }
        WrapSafeText(
            text = content.headline.resolve(),
            modifier = Modifier.fillMaxWidth(),
            style = DuckTypography.PanelTitle,
            color = MaterialTheme.colorScheme.onSurface,
        )
        // The full evidence stays in the detector's card; a finding only points to it.
        WrapSafeText(
            text = content.detail.resolve(),
            modifier = Modifier.fillMaxWidth(),
            style = DuckTypography.PanelSupporting,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = FINDING_DETAIL_MAX_LINES,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun DashboardFindingSeverityTag(
    finding: DashboardFindingModel,
    label: String,
) {
    AdaptiveSeverityTag(
        severity = finding.displaySeverity,
        infoKind = finding.displayInfoKind,
        label = label,
    )
}
