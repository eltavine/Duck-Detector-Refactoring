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

package com.eltavine.duckdetector.features.kernelcheck.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.DeveloperBoard
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Warning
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
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckCardModel
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckDetailRowCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckHeaderFact
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckHeaderFactCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckImpactItemCopy

@Composable
internal fun KernelCheckDetectorCard(
    model: KernelCheckCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = model.copy
    val sections = copy.sections
    CompositionLocalProvider(LocalDetectorCopyScope provides DetectorCopyScope.Resolved) {
        DetectorCardFrame(
            title = copy.title.resolve(),
            subtitle = copy.subtitle.resolve(),
            status = model.status,
            verdict = copy.verdict.resolve(),
            summary = copy.summary.resolve(),
            leadingIcon = Icons.Rounded.DeveloperBoard,
            modifier = modifier,
            headerFacts = {
                KernelCheckCollapsedOverview(facts = copy.headerFacts)
            },
        ) {
            DetectorSectionGroup {
                item(visible = copy.identityRows.isNotEmpty()) {
                    KernelCheckDetailSection(
                        title = sections.identity.resolve(),
                        icon = Icons.Rounded.Description,
                        rows = copy.identityRows,
                        showDivider = copy.anomalyRows.isNotEmpty() || copy.behaviorRows.isNotEmpty() ||
                            copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.anomalyRows.isNotEmpty()) {
                    KernelCheckDetailSection(
                        title = sections.anomalies.resolve(),
                        icon = Icons.Rounded.Warning,
                        rows = copy.anomalyRows,
                        showDivider = copy.behaviorRows.isNotEmpty() || copy.impactItems.isNotEmpty() ||
                            copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.behaviorRows.isNotEmpty()) {
                    KernelCheckDetailSection(
                        title = sections.behavior.resolve(),
                        icon = Icons.Rounded.BugReport,
                        rows = copy.behaviorRows,
                        showDivider = copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.impactItems.isNotEmpty()) {
                    KernelCheckImpactSection(
                        title = sections.impact.resolve(),
                        icon = Icons.Rounded.CrisisAlert,
                        items = copy.impactItems,
                        showDivider = copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.methodRows.isNotEmpty()) {
                    KernelCheckDetailSection(
                        title = sections.methods.resolve(),
                        icon = Icons.Rounded.Search,
                        rows = copy.methodRows,
                        showDivider = copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.scanRows.isNotEmpty()) {
                    KernelCheckDetailSection(
                        title = sections.scan.resolve(),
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
private fun KernelCheckCollapsedOverview(
    facts: List<KernelCheckHeaderFactCopy>,
) {
    val identity = facts.firstOrNull { it.fact == KernelCheckHeaderFact.IDENTITY } ?: return
    val boot = facts.firstOrNull { it.fact == KernelCheckHeaderFact.BOOT } ?: return
    val behavior = facts.firstOrNull { it.fact == KernelCheckHeaderFact.BEHAVIOR } ?: return
    val native = facts.firstOrNull { it.fact == KernelCheckHeaderFact.NATIVE } ?: return

    DetectorFactPairsRow(
        topStart = identity.asDetectorFact(),
        bottomStart = boot.asDetectorFact(),
        topEnd = behavior.asDetectorFact(),
        bottomEnd = native.asDetectorFact(),
    )
}

@Composable
private fun KernelCheckHeaderFactCopy.asDetectorFact() =
    DetectorFact(label = label.resolve(), value = value.resolve(), status = status)

@Composable
private fun KernelCheckDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<KernelCheckDetailRowCopy>,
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
                KernelCheckDetailRow(row = row)
                if (index < rows.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@Composable
private fun KernelCheckDetailRow(
    row: KernelCheckDetailRowCopy,
) {
    DetectorDetailRowBlock(
        label = row.label.resolve(),
        value = row.value.resolve(),
        status = row.status,
        detail = row.detail?.resolve(),
        detailMonospace = row.detailMonospace,
    )
}

@Composable
private fun KernelCheckImpactSection(
    title: String,
    icon: ImageVector,
    items: List<KernelCheckImpactItemCopy>,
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
                KernelCheckImpactRow(item = item)
            }
        }
    }
}

@Composable
private fun KernelCheckImpactRow(
    item: KernelCheckImpactItemCopy,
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
