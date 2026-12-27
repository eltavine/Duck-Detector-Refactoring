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

package com.eltavine.duckdetector.features.zygisk.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.MenuBook
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.CrisisAlert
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
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskCardModel
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskDetailRowCopy
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskHeaderFact
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskHeaderFactCopy
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskImpactCopy
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskRowIcon

@Composable
internal fun ZygiskDetectorCard(
    model: ZygiskCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = model.copy
    val title = copy.title.resolve()
    val subtitle = copy.subtitle.resolve()
    val verdict = copy.verdict.resolve()
    val summary = copy.summary.resolve()
    val stateTitle = copy.securityStateSectionTitle.resolve()
    val impactTitle = copy.impactSectionTitle.resolve()
    val methodsTitle = copy.detectionMethodsSectionTitle.resolve()
    val signalsTitle = copy.signalsSectionTitle.resolve()
    val referencesTitle = copy.referencesSectionTitle.resolve()

    CompositionLocalProvider(
        LocalDetectorCopyScope provides DetectorCopyScope.Resolved,
    ) {
        DetectorCardFrame(
            title = title,
            subtitle = subtitle,
            status = model.status,
            verdict = verdict,
            summary = summary,
            leadingIcon = Icons.Rounded.Code,
            modifier = modifier,
            headerFacts = { ZygiskCollapsedOverview(copy.headerFacts) },
        ) {
            DetectorSectionGroup {
                item(visible = copy.stateRows.isNotEmpty()) {
                    ZygiskDetailSection(
                        title = stateTitle,
                        icon = Icons.Rounded.Info,
                        rows = copy.stateRows,
                        showDivider = copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.signalRows.isNotEmpty() || copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.impactItems.isNotEmpty()) {
                    ZygiskImpactSection(
                        title = impactTitle,
                        icon = Icons.Rounded.CrisisAlert,
                        items = copy.impactItems,
                        showDivider = copy.methodRows.isNotEmpty() || copy.signalRows.isNotEmpty() ||
                            copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.methodRows.isNotEmpty()) {
                    ZygiskDetailSection(
                        title = methodsTitle,
                        icon = Icons.Rounded.Search,
                        rows = copy.methodRows,
                        showDivider = copy.signalRows.isNotEmpty() || copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.signalRows.isNotEmpty()) {
                    ZygiskDetailSection(
                        title = signalsTitle,
                        icon = Icons.Rounded.Memory,
                        rows = copy.signalRows,
                        showDivider = copy.references.isNotEmpty(),
                    )
                }
                item(visible = copy.references.isNotEmpty()) {
                    DetectorSectionFrame(
                        title = referencesTitle,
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
private fun ZygiskCollapsedOverview(facts: List<ZygiskHeaderFactCopy>) {
    val state = facts.firstOrNull { it.fact == ZygiskHeaderFact.STATE } ?: return
    val confidence = facts.firstOrNull { it.fact == ZygiskHeaderFact.CONFIDENCE } ?: return
    val fdTrap = facts.firstOrNull { it.fact == ZygiskHeaderFact.FD_TRAP } ?: return
    val native = facts.firstOrNull { it.fact == ZygiskHeaderFact.NATIVE } ?: return
    DetectorFactPairsRow(
        topStart = state.asDetectorFact(),
        bottomStart = confidence.asDetectorFact(),
        topEnd = fdTrap.asDetectorFact(),
        bottomEnd = native.asDetectorFact(),
    )
}

@Composable
private fun ZygiskHeaderFactCopy.asDetectorFact() = DetectorFact(
    label = label.resolve(),
    value = value.resolve(),
    status = status,
)

@Composable
private fun ZygiskDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<ZygiskDetailRowCopy>,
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
                ZygiskDetailRow(row)
                if (index < rows.lastIndex) DetectorHairline()
            }
        }
    }
}

@Composable
private fun ZygiskDetailRow(row: ZygiskDetailRowCopy) {
    val appearance = rememberStatusAppearance(row.status)
    DetectorDetailRowBlock(
        label = row.label.resolve(),
        value = row.value.resolve(),
        status = row.status,
        detail = row.detail.map { it.resolve() }.joinToString("\n").ifEmpty { null },
        detailMonospace = row.detailMonospace,
        statusIcon = rowIcon(row, appearance.icon),
    )
}

@Composable
private fun ZygiskImpactSection(
    title: String,
    icon: ImageVector,
    items: List<ZygiskImpactCopy>,
    showDivider: Boolean = true,
) {
    DetectorSectionFrame(
        title = title,
        icon = icon,
        severity = highestSectionSeverity(items.map { it.status }),
        showDivider = showDivider,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items.forEach { item -> ZygiskImpactRow(item) }
        }
    }
}

@Composable
private fun ZygiskImpactRow(item: ZygiskImpactCopy) {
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

private fun rowIcon(row: ZygiskDetailRowCopy, fallback: ImageVector): ImageVector =
    when (row.icon) {
        ZygiskRowIcon.CROSS_PROCESS -> Icons.Rounded.SyncAlt
        ZygiskRowIcon.LINKER -> Icons.Rounded.FolderZip
        ZygiskRowIcon.MEMORY -> Icons.Rounded.Memory
        null -> fallback
    }
