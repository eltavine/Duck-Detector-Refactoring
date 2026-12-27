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

package com.eltavine.duckdetector.features.memory.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.CallSplit
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Map
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.DetectorActionButton
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPair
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
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryHeaderFactCopy
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryImpactCopy
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryRowCopy
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryCardModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryHeaderFact
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon
import com.eltavine.duckdetector.features.memory.ui.MemoryIntegrityDialog

@Composable
internal fun MemoryDetectorCard(
    model: MemoryCardModel,
    modifier: Modifier = Modifier,
) {
    var showIntegrityDialog by rememberSaveable { mutableStateOf(false) }
    val copy = model.copy
    val integrityVisible = model.integrityOverview.visible

    MemoryIntegrityDialog(
        show = showIntegrityDialog,
        overview = copy.integrity,
        inspector = copy.inspector,
        onDismiss = { showIntegrityDialog = false },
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
            leadingIcon = Icons.Rounded.Memory,
            modifier = modifier,
            headerFacts = { MemoryCollapsedOverview(facts = copy.headerFacts) },
            footerActions = {
                if (integrityVisible) {
                    DetectorActionButton(
                        label = copy.inspector.action.resolve(),
                        icon = Icons.Rounded.VerifiedUser,
                        onClick = { showIntegrityDialog = true },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
        ) {
            DetectorSectionGroup {
                item(visible = integrityVisible) {
                    MemoryIntegritySection(
                        title = copy.sections.integrity.resolve(),
                        overview = copy.integrity,
                        showDivider = copy.hookRows.isNotEmpty() || copy.mappingRows.isNotEmpty() ||
                            copy.loaderRows.isNotEmpty() || copy.impactItems.isNotEmpty() ||
                            copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }
                item(visible = copy.hookRows.isNotEmpty()) {
                    MemoryDetailSection(
                        title = copy.sections.hooks.resolve(),
                        icon = Icons.Rounded.Memory,
                        rows = copy.hookRows,
                        showDivider = copy.mappingRows.isNotEmpty() || copy.loaderRows.isNotEmpty() ||
                            copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty(),
                    )
                }
                item(visible = copy.mappingRows.isNotEmpty()) {
                    MemoryDetailSection(
                        title = copy.sections.mappings.resolve(),
                        icon = Icons.Rounded.Map,
                        rows = copy.mappingRows,
                        showDivider = copy.loaderRows.isNotEmpty() || copy.impactItems.isNotEmpty() ||
                            copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }
                item(visible = copy.loaderRows.isNotEmpty()) {
                    MemoryDetailSection(
                        title = copy.sections.loader.resolve(),
                        icon = Icons.Rounded.Visibility,
                        rows = copy.loaderRows,
                        showDivider = copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty(),
                    )
                }
                item(visible = copy.impactItems.isNotEmpty()) {
                    MemoryImpactSection(
                        title = copy.sections.impact.resolve(),
                        icon = Icons.Rounded.CrisisAlert,
                        items = copy.impactItems,
                        showDivider = copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }
                item(visible = copy.methodRows.isNotEmpty()) {
                    MemoryDetailSection(
                        title = copy.sections.methods.resolve(),
                        icon = Icons.Rounded.Search,
                        rows = copy.methodRows,
                        showDivider = copy.scanRows.isNotEmpty(),
                    )
                }
                item(visible = copy.scanRows.isNotEmpty()) {
                    MemoryDetailSection(
                        title = copy.sections.scan.resolve(),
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
private fun MemoryCollapsedOverview(
    facts: List<MemoryHeaderFactCopy>,
) {
    val critical = facts.firstOrNull { it.fact == MemoryHeaderFact.CRITICAL } ?: return
    val review = facts.firstOrNull { it.fact == MemoryHeaderFact.REVIEW } ?: return
    val hooks = facts.firstOrNull { it.fact == MemoryHeaderFact.HOOKS } ?: return
    val runtime = facts.firstOrNull { it.fact == MemoryHeaderFact.RUNTIME } ?: return

    DetectorFactPairsRow(
        topStart = critical.asDetectorFact(),
        bottomStart = review.asDetectorFact(),
        topEnd = hooks.asDetectorFact(),
        bottomEnd = runtime.asDetectorFact(),
    )
}

@Composable
private fun MemoryFactPairCard(
    primary: MemoryHeaderFactCopy,
    secondary: MemoryHeaderFactCopy,
    modifier: Modifier = Modifier,
) {
    DetectorFactPair(
        primary = primary.asDetectorFact(),
        secondary = secondary.asDetectorFact(),
        modifier = modifier,
    )
}

@Composable
private fun MemoryHeaderFactCopy.asDetectorFact() =
    DetectorFact(label = label.resolve(), value = value.resolve(), status = status)

@Composable
private fun MemoryDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<MemoryRowCopy>,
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
                MemoryDetailRow(row = row)
                if (index < rows.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@Composable
internal fun MemoryDetailRow(
    row: MemoryRowCopy,
) {
    val appearance = rememberStatusAppearance(row.status)
    DetectorDetailRowBlock(
        label = row.label.resolve(),
        value = row.value.resolve(),
        status = row.status,
        detail = row.detail?.resolve(),
        detailMonospace = row.detailMonospace,
        statusIcon = when (row.icon) {
            MemoryRowIcon.VDSO -> Icons.Rounded.Memory
            MemoryRowIcon.SIGNAL_HANDLER -> Icons.Rounded.Visibility
            MemoryRowIcon.CODE_INTEGRITY -> Icons.Rounded.VerifiedUser
            MemoryRowIcon.TRAMPOLINE_JUMP -> Icons.AutoMirrored.Rounded.CallSplit
            null -> appearance.icon
        },
    )
}

@Composable
private fun MemoryImpactSection(
    title: String,
    icon: ImageVector,
    items: List<MemoryImpactCopy>,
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
                MemoryImpactRow(item = item)
            }
        }
    }
}

@Composable
private fun MemoryImpactRow(
    item: MemoryImpactCopy,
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
