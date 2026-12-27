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

package com.eltavine.duckdetector.features.adbruntime.ui.card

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
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeCardModel
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeDetailRowCopy
import com.eltavine.duckdetector.features.adbruntime.presentation.model.AdbRuntimeHeaderFactCopy

@Composable
internal fun AdbRuntimeDetectorCard(
    model: AdbRuntimeCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = model.copy
    val title = copy.title.resolve()
    val subtitle = copy.subtitle.resolve()
    val verdict = copy.verdict.resolve()
    val summary = copy.summary.resolve()
    val inconsistenciesTitle = copy.inconsistenciesSectionTitle.resolve()
    val impactTitle = copy.impactSectionTitle.resolve()
    val methodsTitle = copy.detectionMethodsSectionTitle.resolve()
    val scanTitle = copy.scanSummarySectionTitle.resolve()
    val headerFacts = copy.headerFacts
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
            headerFacts = { AdbRuntimeOverview(headerFacts) },
        ) {
            DetectorSectionGroup {
                item(visible = signalRows.isNotEmpty()) {
                    AdbRuntimeRowSection(
                        sectionKey = "adbruntime.inconsistencies",
                        title = inconsistenciesTitle,
                        icon = Icons.Rounded.Policy,
                        rows = signalRows,
                        showDivider = impactRows.isNotEmpty() || methodRows.isNotEmpty() || scanRows.isNotEmpty(),
                    )
                }
                item(visible = impactRows.isNotEmpty()) {
                    AdbRuntimeRowSection(
                        sectionKey = "adbruntime.impact",
                        title = impactTitle,
                        icon = Icons.Rounded.CrisisAlert,
                        rows = impactRows,
                        showDivider = methodRows.isNotEmpty() || scanRows.isNotEmpty(),
                    )
                }
                item(visible = methodRows.isNotEmpty()) {
                    AdbRuntimeRowSection(
                        sectionKey = "adbruntime.methods",
                        title = methodsTitle,
                        icon = Icons.Rounded.Search,
                        rows = methodRows,
                        showDivider = scanRows.isNotEmpty(),
                    )
                }
                item(visible = scanRows.isNotEmpty()) {
                    AdbRuntimeRowSection(
                        sectionKey = "adbruntime.scan",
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
private fun AdbRuntimeRowSection(
    sectionKey: String,
    title: String,
    icon: ImageVector,
    rows: List<AdbRuntimeDetailRowCopy>,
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
                label = row.label.resolve(),
                value = row.value.resolve(),
                status = row.status,
                detail = if (row.detail.isEmpty()) {
                    null
                } else {
                    row.detail.map { line -> line.resolve() }.distinct().joinToString("\n")
                },
            )
            if (index < rows.lastIndex) {
                DetectorHairline()
            }
        }
    }
}

@Composable
private fun AdbRuntimeOverview(facts: List<AdbRuntimeHeaderFactCopy>) {
    if (facts.size != 4) return
    DetectorFactPairsRow(
        topStart = facts[0].asDetectorFact(),
        bottomStart = facts[1].asDetectorFact(),
        topEnd = facts[2].asDetectorFact(),
        bottomEnd = facts[3].asDetectorFact(),
    )
}

@Composable
private fun AdbRuntimeHeaderFactCopy.asDetectorFact(): DetectorFact = DetectorFact(
    label = label.resolve(),
    value = value.resolve(),
    status = status,
)
