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

package com.eltavine.duckdetector.features.virtualization.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.MenuBook
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.SyncAlt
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
import com.eltavine.duckdetector.features.virtualization.presentation.model.VirtualizationCardModel
import com.eltavine.duckdetector.features.virtualization.presentation.model.VirtualizationFactCopy
import com.eltavine.duckdetector.features.virtualization.presentation.model.VirtualizationImpactCopy
import com.eltavine.duckdetector.features.virtualization.presentation.model.VirtualizationRowCopy

@Composable
internal fun VirtualizationDetectorCard(
    model: VirtualizationCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = model.copy
    val title = copy.title.resolve()
    val subtitle = copy.subtitle.resolve()
    val verdict = copy.verdict.resolve()
    val summary = copy.summary.resolve()
    CompositionLocalProvider(
        LocalDetectorCopyScope provides DetectorCopyScope.Resolved,
    ) {
        DetectorCardFrame(
            title = title,
            subtitle = subtitle,
            status = model.status,
            verdict = verdict,
            summary = summary,
            leadingIcon = Icons.Rounded.Dns,
            modifier = modifier,
            headerFacts = {
                VirtualizationCollapsedOverview(copy.headerFacts)
            },
        ) {
            DetectorSectionGroup {
                item(visible = copy.environmentRows.isNotEmpty()) {
                    VirtualizationDetailSection(
                        copy.environmentTitle.resolve(),
                        Icons.Rounded.Info,
                        copy.environmentRows,
                        showDivider = copy.runtimeRows.isNotEmpty() || copy.consistencyRows.isNotEmpty() ||
                            copy.honeypotRows.isNotEmpty() || copy.hostAppRows.isNotEmpty() ||
                            copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty() || copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.runtimeRows.isNotEmpty()) {
                    VirtualizationDetailSection(
                        copy.runtimeTitle.resolve(),
                        Icons.Rounded.Memory,
                        copy.runtimeRows,
                        showDivider = copy.consistencyRows.isNotEmpty() || copy.honeypotRows.isNotEmpty() ||
                            copy.hostAppRows.isNotEmpty() || copy.impactItems.isNotEmpty() ||
                            copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty() || copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.consistencyRows.isNotEmpty()) {
                    VirtualizationDetailSection(
                        copy.consistencyTitle.resolve(),
                        Icons.Rounded.SyncAlt,
                        copy.consistencyRows,
                        showDivider = copy.honeypotRows.isNotEmpty() || copy.hostAppRows.isNotEmpty() ||
                            copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty() || copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.honeypotRows.isNotEmpty()) {
                    VirtualizationDetailSection(
                        copy.honeypotTitle.resolve(),
                        Icons.Rounded.Search,
                        copy.honeypotRows,
                        showDivider = copy.hostAppRows.isNotEmpty() || copy.impactItems.isNotEmpty() ||
                            copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty() || copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.hostAppRows.isNotEmpty()) {
                    VirtualizationDetailSection(
                        copy.hostAppsTitle.resolve(),
                        Icons.Rounded.FolderZip,
                        copy.hostAppRows,
                        showDivider = copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty() || copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.impactItems.isNotEmpty()) {
                    VirtualizationImpactSection(
                        copy.impactTitle.resolve(),
                        Icons.Rounded.CrisisAlert,
                        copy.impactItems,
                        showDivider = copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty() ||
                            copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.methodRows.isNotEmpty()) {
                    VirtualizationDetailSection(
                        copy.methodsTitle.resolve(),
                        Icons.Rounded.Search,
                        copy.methodRows,
                        showDivider = copy.scanRows.isNotEmpty() || copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.scanRows.isNotEmpty()) {
                    VirtualizationDetailSection(
                        copy.scanTitle.resolve(),
                        Icons.Rounded.Info,
                        copy.scanRows,
                        showDivider = copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.references.isNotEmpty()) {
                    DetectorSectionFrame(
                        title = copy.referencesTitle.resolve(),
                        icon = Icons.AutoMirrored.Rounded.MenuBook,
                        showDivider = false,
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            copy.references.forEach { reference ->
                                WrapSafeText(
                                    text = reference.resolve(),
                                    modifier = Modifier.fillMaxWidth(),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun VirtualizationCollapsedOverview(facts: List<VirtualizationFactCopy>) {
    if (facts.size != 4) return
    DetectorFactPairsRow(
        topStart = facts[0].asDetectorFact(),
        bottomStart = facts[1].asDetectorFact(),
        topEnd = facts[2].asDetectorFact(),
        bottomEnd = facts[3].asDetectorFact(),
    )
}

@Composable
private fun VirtualizationFactCopy.asDetectorFact() =
    DetectorFact(label = label.resolve(), value = value.resolve(), status = status)

@Composable
private fun VirtualizationDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<VirtualizationRowCopy>,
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
                DetectorDetailRowBlock(
                    label = row.label.resolve(),
                    value = row.value.resolve(),
                    status = row.status,
                    detail = row.detail?.resolve(),
                    detailMonospace = row.detailMonospace,
                )
                if (index < rows.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@Composable
private fun VirtualizationImpactSection(
    title: String,
    icon: ImageVector,
    items: List<VirtualizationImpactCopy>,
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
                VirtualizationImpactRow(item)
            }
        }
    }
}

@Composable
private fun VirtualizationImpactRow(item: VirtualizationImpactCopy) {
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
            modifier = Modifier.size(18.dp),
        )
        WrapSafeText(
            text = item.text.resolve(),
            modifier = Modifier.weight(1f),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
