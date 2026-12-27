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
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.DeveloperMode
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Search
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.DetectorActionButton
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPairsRow
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.MetricChip
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.model.MetricChipModel
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeDetailRowCopy
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeHeaderFactCopy
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeMetricCopy
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeSectionCopy
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeSectionKind
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeCardModel
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeHeaderFact
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeRowIcon
import com.eltavine.duckdetector.features.artruntime.ui.ArtRuntimeInspectorDialog

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ArtRuntimeDetectorCard(
    model: ArtRuntimeCardModel,
    modifier: Modifier = Modifier,
) {
    var showInspectorDialog by rememberSaveable { mutableStateOf(false) }
    val copy = model.copy

    ArtRuntimeInspectorDialog(
        show = showInspectorDialog,
        copy = copy.inspector,
        onDismiss = { showInspectorDialog = false },
    )

    CompositionLocalProvider(
        LocalDetectorCopyScope provides DetectorCopyScope.Resolved,
    ) {
        DetectorCardFrame(
            title = copy.title.resolve(),
            subtitle = copy.subtitle.resolve(),
            status = model.status,
            verdict = copy.verdict.resolve(),
            summary = copy.summary.resolve(),
            leadingIcon = Icons.Rounded.DeveloperMode,
            modifier = modifier,
            headerFacts = { ArtRuntimeCollapsedOverview(facts = copy.headerFacts) },
            footerActions = {
                if (model.inspectorVisible) {
                    DetectorActionButton(
                        label = copy.inspectorAction.resolve(),
                        icon = Icons.Rounded.AccountTree,
                        onClick = { showInspectorDialog = true },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
        ) {
            DetectorSectionGroup {
                val hasContent: (ArtRuntimeSectionCopy) -> Boolean = { section ->
                    when (section.kind) {
                        ArtRuntimeSectionKind.TELEMETRY -> copy.metrics.isNotEmpty()
                        else -> section.rows.isNotEmpty()
                    }
                }
                copy.sections.forEachIndexed { index, section ->
                    item(visible = hasContent(section)) {
                        ArtRuntimeSectionContent(
                            section = section,
                            metrics = copy.metrics,
                            showDivider = section.kind != ArtRuntimeSectionKind.SCAN &&
                                copy.sections.drop(index + 1).any(hasContent),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ArtRuntimeCollapsedOverview(facts: List<ArtRuntimeHeaderFactCopy>) {
    val methods = facts.firstOrNull { it.fact == ArtRuntimeHeaderFact.METHODS } ?: return
    val debugger = facts.firstOrNull { it.fact == ArtRuntimeHeaderFact.DEBUGGER } ?: return
    val tracer = facts.firstOrNull { it.fact == ArtRuntimeHeaderFact.TRACER } ?: return
    val threads = facts.firstOrNull { it.fact == ArtRuntimeHeaderFact.THREADS } ?: return

    DetectorFactPairsRow(
        topStart = methods.asDetectorFact(),
        bottomStart = debugger.asDetectorFact(),
        topEnd = tracer.asDetectorFact(),
        bottomEnd = threads.asDetectorFact(),
    )
}

@Composable
private fun ArtRuntimeHeaderFactCopy.asDetectorFact() = DetectorFact(
    label = label.resolve(),
    value = value.resolve(),
    status = status,
)

@Composable
private fun ArtRuntimeSectionContent(
    section: ArtRuntimeSectionCopy,
    metrics: List<ArtRuntimeMetricCopy>,
    showDivider: Boolean,
) {
    DetectorSectionFrame(
        stateKey = "artruntime.${section.kind.id}",
        title = section.title.resolve(),
        icon = section.kind.icon(),
        severity = if (section.kind == ArtRuntimeSectionKind.TELEMETRY) {
            highestSectionSeverity(metrics.map { it.status })
        } else {
            highestSectionSeverity(section.rows.map { it.status })
        },
        showDivider = showDivider,
    ) {
        when (section.kind) {
            ArtRuntimeSectionKind.TELEMETRY -> ArtRuntimeMetrics(metrics = metrics)
            else -> ArtRuntimeDetailRows(rows = section.rows)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ArtRuntimeMetrics(metrics: List<ArtRuntimeMetricCopy>) {
    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        metrics.forEach { metric ->
            MetricChip(
                chip = MetricChipModel(
                    label = metric.label.resolve(),
                    value = metric.value.resolve(),
                    status = metric.status,
                ),
            )
        }
    }
}

@Composable
private fun ArtRuntimeDetailRows(rows: List<ArtRuntimeDetailRowCopy>) {
    Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
        rows.forEachIndexed { index, row ->
            val appearance = rememberStatusAppearance(row.status)
            DetectorDetailRowBlock(
                label = row.label.resolve(),
                value = row.value.resolve(),
                status = row.status,
                detail = row.detail?.resolve(),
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

private fun ArtRuntimeSectionKind.icon(): ImageVector = when (this) {
    ArtRuntimeSectionKind.TELEMETRY -> Icons.Rounded.DeveloperMode
    ArtRuntimeSectionKind.SIGNALS -> Icons.Rounded.BugReport
    ArtRuntimeSectionKind.METHODS -> Icons.Rounded.Search
    ArtRuntimeSectionKind.SCAN -> Icons.Rounded.Info
}
