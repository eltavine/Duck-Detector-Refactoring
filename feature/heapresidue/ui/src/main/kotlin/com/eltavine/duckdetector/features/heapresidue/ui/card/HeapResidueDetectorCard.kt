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

package com.eltavine.duckdetector.features.heapresidue.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Search
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import com.eltavine.duckdetector.core.ui.R as CoreUiR
import com.eltavine.duckdetector.core.ui.heapExportOnDoubleTap
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPairsRow
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.features.heapresidue.detector.HeapResidueDetector
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueCardModel
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueDetailRowModel

@Composable
internal fun HeapResidueDetectorCard(
    model: HeapResidueCardModel,
    modifier: Modifier = Modifier,
) {
    DetectorCardFrame(
        title = model.title,
        subtitle = model.subtitle,
        status = model.status,
        verdict = model.verdict,
        summary = model.summary,
        leadingIcon = Icons.Rounded.Search,
        modifier = modifier,
        headerFacts = { HeapResidueOverview(model.headerFacts) },
    ) {
        DetectorSectionGroup {
            item(visible = model.signalRows.isNotEmpty()) {
                HeapResidueRowSection(
                    sectionKey = "heapresidue.signals",
                    title = stringResource(CoreUiR.string.ui_section_signals),
                    icon = Icons.Rounded.Policy,
                    rows = model.signalRows,
                    showDivider = model.impactRows.isNotEmpty() || model.methodRows.isNotEmpty() || model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.impactRows.isNotEmpty()) {
                HeapResidueRowSection(
                    sectionKey = "heapresidue.impact",
                    title = stringResource(CoreUiR.string.ui_section_impact),
                    icon = Icons.Rounded.CrisisAlert,
                    rows = model.impactRows,
                    showDivider = model.methodRows.isNotEmpty() || model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.methodRows.isNotEmpty()) {
                HeapResidueRowSection(
                    sectionKey = "heapresidue.methods",
                    title = stringResource(CoreUiR.string.ui_section_detection_methods),
                    icon = Icons.Rounded.Search,
                    rows = model.methodRows,
                    showDivider = model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.scanRows.isNotEmpty()) {
                HeapResidueRowSection(
                    sectionKey = "heapresidue.scan",
                    title = stringResource(CoreUiR.string.ui_section_scan_summary),
                    icon = Icons.Rounded.Info,
                    rows = model.scanRows,
                    showDivider = false,
                )
            }
        }
    }
}

@Composable
private fun HeapResidueRowSection(
    sectionKey: String,
    title: String,
    icon: ImageVector,
    rows: List<HeapResidueDetailRowModel>,
    showDivider: Boolean,
) {
    if (rows.isEmpty()) {
        return
    }
    DetectorSectionFrame(
        stateKey = sectionKey,
        title = title,
        icon = icon,
        severity = highestSectionSeverity(rows.map { it.status }),
        showDivider = showDivider,
    ) {
        rows.forEachIndexed { index, row ->
            DetectorDetailRowBlock(
                modifier = if (row.canExportHeap) {
                    Modifier.heapExportOnDoubleTap(HeapResidueDetector::exportSnapshot)
                } else Modifier,
                label = row.label,
                value = row.value,
                status = row.status,
                detail = row.detail,
            )
            if (index < rows.lastIndex) {
                DetectorHairline()
            }
        }
    }
}

@Composable
private fun HeapResidueOverview(facts: List<HeapResidueDetailRowModel>) {
    if (facts.size != 4) return
    DetectorFactPairsRow(
        topStart = DetectorFact(facts[0].label, facts[0].value, facts[0].status),
        bottomStart = DetectorFact(facts[1].label, facts[1].value, facts[1].status),
        topEnd = DetectorFact(facts[2].label, facts[2].value, facts[2].status),
        bottomEnd = DetectorFact(facts[3].label, facts[3].value, facts[3].status),
    )
}
