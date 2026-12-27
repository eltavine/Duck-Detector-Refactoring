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

package com.eltavine.duckdetector.features.customrom.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPairsRow
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.features.customrom.presentation.copy.CustomRomFactCopy
import com.eltavine.duckdetector.features.customrom.presentation.copy.CustomRomImpactCopy
import com.eltavine.duckdetector.features.customrom.presentation.copy.CustomRomRowCopy
import com.eltavine.duckdetector.features.customrom.presentation.model.CustomRomCardModel

@Composable
internal fun CustomRomDetectorCard(
    model: CustomRomCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = model.cardCopy
    val sections = copy.sections
    CompositionLocalProvider(LocalDetectorCopyScope provides DetectorCopyScope.Resolved) {
        DetectorCardFrame(
            title = copy.title.resolve(),
            subtitle = copy.subtitle.resolve(),
            status = model.status,
            verdict = copy.verdict.resolve(),
            summary = copy.summary.resolve(),
            leadingIcon = Icons.Rounded.Build,
            modifier = modifier,
            headerFacts = { CustomRomCollapsedOverview(facts = copy.headerFacts) },
        ) {
            DetectorSectionGroup {
                item(visible = copy.buildRows.isNotEmpty()) {
                    CustomRomDetailSection(
                        title = sections.buildSignals.resolve(),
                        icon = Icons.Rounded.Build,
                        rows = copy.buildRows,
                        showDivider = copy.runtimeRows.isNotEmpty() || copy.frameworkRows.isNotEmpty() ||
                            copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.runtimeRows.isNotEmpty()) {
                    CustomRomDetailSection(
                        title = sections.runtimeSignals.resolve(),
                        icon = Icons.Rounded.Apps,
                        rows = copy.runtimeRows,
                        showDivider = copy.frameworkRows.isNotEmpty() || copy.impactItems.isNotEmpty() ||
                            copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.frameworkRows.isNotEmpty()) {
                    CustomRomDetailSection(
                        title = sections.frameworkTraces.resolve(),
                        icon = Icons.Rounded.Folder,
                        rows = copy.frameworkRows,
                        showDivider = copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.impactItems.isNotEmpty()) {
                    CustomRomImpactSection(
                        title = sections.impact.resolve(),
                        icon = Icons.Rounded.CrisisAlert,
                        items = copy.impactItems,
                        showDivider = copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.methodRows.isNotEmpty()) {
                    CustomRomDetailSection(
                        title = sections.methods.resolve(),
                        icon = Icons.Rounded.Search,
                        rows = copy.methodRows,
                        showDivider = copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.scanRows.isNotEmpty()) {
                    CustomRomDetailSection(
                        title = sections.scanSummary.resolve(),
                        icon = Icons.Rounded.Info,
                        rows = copy.scanRows,
                        showDivider = false,
                    )
                }
            }
        }
    }
}

@Composable
private fun CustomRomCollapsedOverview(
    facts: List<CustomRomFactCopy>,
) {
    if (facts.size < 4) return
    DetectorFactPairsRow(
        topStart = facts[0].asDetectorFact(),
        bottomStart = facts[1].asDetectorFact(),
        topEnd = facts[2].asDetectorFact(),
        bottomEnd = facts[3].asDetectorFact(),
    )
}

@Composable
private fun CustomRomFactCopy.asDetectorFact() =
    DetectorFact(label = label.resolve(), value = value.resolve(), status = status)

@Composable
private fun CustomRomDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<CustomRomRowCopy>,
    showDivider: Boolean = true,
) {
    DetectorSectionFrame(
        title = title,
        icon = icon,
        severity = highestSectionSeverity(rows.map { it.status }),
        showDivider = showDivider,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
            rows.forEachIndexed { index, row ->
                CustomRomDetailRow(row = row)
                if (index < rows.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@Composable
private fun CustomRomDetailRow(
    row: CustomRomRowCopy,
) {
    DetectorDetailRowBlock(
        label = row.label.resolve(),
        value = row.value.resolve(),
        status = row.status,
        detail = row.detail
            ?.takeIf { it.isNotEmpty() }
            ?.map { text -> text.resolve() }
            ?.joinToString(separator = "\n"),
        detailMonospace = row.detailMonospace,
    )
}

@Composable
private fun CustomRomImpactSection(
    title: String,
    icon: ImageVector,
    items: List<CustomRomImpactCopy>,
    showDivider: Boolean = true,
) {
    DetectorSectionFrame(
        title = title,
        icon = icon,
        severity = highestSectionSeverity(items.map { it.status }),
        showDivider = showDivider,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items.forEach { item ->
                CustomRomImpactRow(item = item)
            }
        }
    }
}

@Composable
private fun CustomRomImpactRow(
    item: CustomRomImpactCopy,
) {
    val appearance = rememberStatusAppearance(item.status)
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        DuckIcon(
            imageVector = appearance.icon,
            contentDescription = null,
            tint = appearance.iconTint,
            modifier = Modifier.size(16.dp),
        )
        WrapSafeText(
            text = item.text.resolve(),
            modifier = Modifier.fillMaxWidth(),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
