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

package com.eltavine.duckdetector.features.artruntime.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.DeveloperMode
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Search
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.DetectorActionButton
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPair
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.MetricChip
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.model.MetricChipModel
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeCardModel
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeDetailRowModel
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeHeaderFact
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeHeaderFactModel
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeMetricKind
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeRowIcon
import com.eltavine.duckdetector.features.artruntime.ui.ArtRuntimeInspectorDialog
import com.eltavine.duckdetector.features.artruntime.ui.R

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ArtRuntimeDetectorCard(
    model: ArtRuntimeCardModel,
    modifier: Modifier = Modifier,
) {
    var showInspectorDialog by rememberSaveable { mutableStateOf(false) }

    ArtRuntimeInspectorDialog(
        show = showInspectorDialog,
        totalTaskCount = model.totalTaskCount,
        artDaemonCount = model.artDaemonCount,
        threadRows = model.threadRows,
        onDismiss = { showInspectorDialog = false },
    )

    DetectorCardFrame(
        title = model.title,
        subtitle = model.subtitle,
        status = model.status,
        verdict = model.verdict,
        summary = model.summary,
        leadingIcon = Icons.Rounded.DeveloperMode,
        modifier = modifier,
        headerFacts = {
            ArtRuntimeCollapsedOverview(model = model)
        },
        footerActions = {
            if (model.inspectorVisible) {
                DetectorActionButton(
                    label = stringResource(
                        R.string.artruntime_inspector_open_action,
                        model.threadRows.size,
                    ),
                    icon = Icons.Rounded.AccountTree,
                    onClick = { showInspectorDialog = true },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
    ) {
        DetectorSectionGroup {
            item(visible = model.metrics.isNotEmpty()) {
                DetectorSectionFrame(
                    stateKey = "artruntime.telemetry",
                    title = stringResource(R.string.artruntime_section_telemetry),
                    icon = Icons.Rounded.DeveloperMode,
                    severity = highestSectionSeverity(model.metrics.map { it.status }),
                    showDivider = model.signalRows.isNotEmpty() || model.methodRows.isNotEmpty() ||
                        model.scanRows.isNotEmpty(),
                ) {
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        model.metrics.forEach { metric ->
                            MetricChip(
                                chip = MetricChipModel(
                                    label = metricLabel(metric.kind),
                                    value = metric.value,
                                    status = metric.status,
                                ),
                            )
                        }
                    }
                }
            }
            item(visible = model.signalRows.isNotEmpty()) {
                ArtRuntimeDetailSection(
                    title = stringResource(R.string.artruntime_section_signals),
                    icon = Icons.Rounded.BugReport,
                    rows = model.signalRows,
                    showDivider = model.methodRows.isNotEmpty() || model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.methodRows.isNotEmpty()) {
                ArtRuntimeDetailSection(
                    title = stringResource(R.string.artruntime_section_methods),
                    icon = Icons.Rounded.Search,
                    rows = model.methodRows,
                    showDivider = model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.scanRows.isNotEmpty()) {
                ArtRuntimeDetailSection(
                    title = stringResource(R.string.artruntime_section_scan_summary),
                    icon = Icons.Rounded.Info,
                    rows = model.scanRows,
                    showDivider = false,
                )
            }
        }
    }
}

@Composable
private fun ArtRuntimeCollapsedOverview(model: ArtRuntimeCardModel) {
    val methods = model.headerFacts.firstOrNull { it.fact == ArtRuntimeHeaderFact.METHODS } ?: return
    val debugger = model.headerFacts.firstOrNull { it.fact == ArtRuntimeHeaderFact.DEBUGGER } ?: return
    val tracer = model.headerFacts.firstOrNull { it.fact == ArtRuntimeHeaderFact.TRACER } ?: return
    val threads = model.headerFacts.firstOrNull { it.fact == ArtRuntimeHeaderFact.THREADS } ?: return

    Row(
        modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.Top,
    ) {
        DetectorFactPair(
            primary = methods.asDetectorFact(),
            secondary = debugger.asDetectorFact(),
            modifier = Modifier.weight(1f),
        )
        DetectorFactPair(
            primary = tracer.asDetectorFact(),
            secondary = threads.asDetectorFact(),
            modifier = Modifier.weight(1f),
        )
    }
}

private fun ArtRuntimeHeaderFactModel.asDetectorFact() =
    DetectorFact(label = label, value = value, status = status)

@Composable
private fun ArtRuntimeDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<ArtRuntimeDetailRowModel>,
    showDivider: Boolean,
) {
    DetectorSectionFrame(
        title = title,
        icon = icon,
        severity = highestSectionSeverity(rows.map { it.status }),
        showDivider = showDivider,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
            rows.forEachIndexed { index, row ->
                val appearance = rememberStatusAppearance(row.status)
                DetectorDetailRowBlock(
                    label = row.label,
                    value = row.value,
                    status = row.status,
                    detail = row.detail,
                    detailMonospace = row.detailMonospace,
                    statusIcon = when (row.icon) {
                        ArtRuntimeRowIcon.METHOD_FLAG -> Icons.Rounded.Code
                        ArtRuntimeRowIcon.DEBUGGER -> Icons.Rounded.BugReport
                        ArtRuntimeRowIcon.THREADS -> Icons.Rounded.AccountTree
                        null -> appearance.icon
                    },
                )
                if (index < rows.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@Composable
private fun metricLabel(kind: ArtRuntimeMetricKind): String = when (kind) {
    ArtRuntimeMetricKind.AUDITED_METHODS -> stringResource(R.string.artruntime_metric_audited_methods)
    ArtRuntimeMetricKind.SECCOMP_MODE -> stringResource(R.string.artruntime_metric_seccomp_mode)
    ArtRuntimeMetricKind.ART_DAEMONS -> stringResource(R.string.artruntime_metric_art_daemons)
}
