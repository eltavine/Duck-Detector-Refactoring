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

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Search
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPairsRow
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.heapExportOnDoubleTap
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.features.heapresidue.detector.HeapResidueDetector
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueDetailRowCopy
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueCardModel

@Composable
internal fun HeapResidueDetectorCard(
    model: HeapResidueCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = model.cardCopy
    val title = copy.title.resolve()
    val subtitle = copy.subtitle.resolve()
    val verdict = copy.verdict.resolve()
    val summary = copy.summary.resolve()
    val signalsTitle = copy.sections.signals.resolve()
    val impactTitle = copy.sections.impact.resolve()
    val methodsTitle = copy.sections.methods.resolve()
    val scanTitle = copy.sections.scan.resolve()
    val signalRows = copy.signalRows
    val impactRows = copy.impactRows
    val methodRows = copy.methodRows
    val scanRows = copy.scanRows
    CompositionLocalProvider(
        LocalDetectorCopyScope provides DetectorCopyScope.Resolved,
    ) {
        DetectorCardFrame(
            title = title,
            subtitle = subtitle,
            status = model.status,
            verdict = verdict,
            summary = summary,
            leadingIcon = Icons.Rounded.Search,
            modifier = modifier,
            headerFacts = { HeapResidueOverview(copy.headerFacts) },
        ) {
            DetectorSectionGroup {
                item(visible = signalRows.isNotEmpty()) {
                    HeapResidueRowSection(
                        sectionKey = "heapresidue.signals",
                        title = signalsTitle,
                        icon = Icons.Rounded.Policy,
                        rows = signalRows,
                        showDivider = impactRows.isNotEmpty() || methodRows.isNotEmpty() || scanRows.isNotEmpty(),
                    )
                }
                item(visible = impactRows.isNotEmpty()) {
                    HeapResidueRowSection(
                        sectionKey = "heapresidue.impact",
                        title = impactTitle,
                        icon = Icons.Rounded.CrisisAlert,
                        rows = impactRows,
                        showDivider = methodRows.isNotEmpty() || scanRows.isNotEmpty(),
                    )
                }
                item(visible = methodRows.isNotEmpty()) {
                    HeapResidueRowSection(
                        sectionKey = "heapresidue.methods",
                        title = methodsTitle,
                        icon = Icons.Rounded.Search,
                        rows = methodRows,
                        showDivider = scanRows.isNotEmpty(),
                    )
                }
                item(visible = scanRows.isNotEmpty()) {
                    HeapResidueRowSection(
                        sectionKey = "heapresidue.scan",
                        title = scanTitle,
                        icon = Icons.Rounded.Info,
                        rows = scanRows,
                        showDivider = false,
                    )
                }
            }
        }
    }
}

@Composable
private fun HeapResidueRowSection(
    sectionKey: String,
    title: String,
    icon: ImageVector,
    rows: List<HeapResidueDetailRowCopy>,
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
                label = row.label.resolve(),
                value = row.value.resolve(),
                status = row.status,
                detail = row.detail?.resolve(),
            )
            if (index < rows.lastIndex) {
                DetectorHairline()
            }
        }
    }
}

@Composable
private fun HeapResidueOverview(facts: List<HeapResidueDetailRowCopy>) {
    if (facts.size != 4) return
    DetectorFactPairsRow(
        topStart = DetectorFact(facts[0].label.resolve(), facts[0].value.resolve(), facts[0].status),
        bottomStart = DetectorFact(facts[1].label.resolve(), facts[1].value.resolve(), facts[1].status),
        topEnd = DetectorFact(facts[2].label.resolve(), facts[2].value.resolve(), facts[2].status),
        bottomEnd = DetectorFact(facts[3].label.resolve(), facts[3].value.resolve(), facts[3].status),
    )
}
