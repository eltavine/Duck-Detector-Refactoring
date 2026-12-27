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

package com.eltavine.duckdetector.features.su.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.vectorResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPairsRow
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.features.su.presentation.model.SuCardCopy
import com.eltavine.duckdetector.features.su.presentation.model.SuCardModel
import com.eltavine.duckdetector.features.su.presentation.model.SuDetailRowCopy
import com.eltavine.duckdetector.features.su.presentation.model.SuHeaderFact
import com.eltavine.duckdetector.features.su.presentation.model.SuHeaderFactCopy
import com.eltavine.duckdetector.features.su.presentation.model.SuImpactCopy
import com.eltavine.duckdetector.features.su.ui.R

@Composable
internal fun SuDetectorCard(
    model: SuCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = model.copy
    val title = copy.title.resolve()
    val subtitle = copy.subtitle.resolve()
    val verdict = copy.verdict.resolve()
    val summary = copy.summary.resolve()
    val artifactRows = copy.artifactRows
    val contextRows = copy.contextRows
    val impactItems = copy.impactItems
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
            leadingIcon = Icons.Rounded.AdminPanelSettings,
            miuixLeadingIcon = ImageVector.vectorResource(R.drawable.ic_kernelsu),
            modifier = modifier,
            headerFacts = {
                SuCollapsedOverview(copy = copy)
            },
        ) {
            DetectorSectionGroup {
                item(visible = artifactRows.isNotEmpty()) {
                    SuDetailSection(
                        title = stringResource(R.string.su_section_root_artifacts),
                        icon = Icons.Rounded.Shield,
                        rows = artifactRows,
                        showDivider = contextRows.isNotEmpty() || impactItems.isNotEmpty() ||
                            methodRows.isNotEmpty() || scanRows.isNotEmpty(),
                    )
                }

                item(visible = contextRows.isNotEmpty()) {
                    SuDetailSection(
                        title = stringResource(R.string.su_section_native_context),
                        icon = Icons.Rounded.Policy,
                        rows = contextRows,
                        showDivider = impactItems.isNotEmpty() || methodRows.isNotEmpty() ||
                            scanRows.isNotEmpty(),
                    )
                }

                item(visible = impactItems.isNotEmpty()) {
                    SuImpactSection(
                        title = stringResource(R.string.su_section_impact),
                        icon = Icons.Rounded.CrisisAlert,
                        items = impactItems,
                        showDivider = methodRows.isNotEmpty() || scanRows.isNotEmpty(),
                    )
                }

                item(visible = methodRows.isNotEmpty()) {
                    SuDetailSection(
                        title = stringResource(R.string.su_section_detection_methods),
                        icon = Icons.Rounded.Search,
                        rows = methodRows,
                        showDivider = scanRows.isNotEmpty(),
                    )
                }

                item(visible = scanRows.isNotEmpty()) {
                    SuDetailSection(
                        title = stringResource(R.string.su_section_scan_summary),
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
private fun SuCollapsedOverview(
    copy: SuCardCopy,
) {
    val facts = copy.headerFacts.associateBy { it.fact }
    val artifacts = facts[SuHeaderFact.ARTIFACTS] ?: return
    val daemons = facts[SuHeaderFact.DAEMONS] ?: return
    val context = facts[SuHeaderFact.CONTEXT] ?: return
    val processes = facts[SuHeaderFact.PROCESSES] ?: return

    DetectorFactPairsRow(
        topStart = artifacts.asDetectorFact(),
        bottomStart = daemons.asDetectorFact(),
        topEnd = context.asDetectorFact(),
        bottomEnd = processes.asDetectorFact(),
    )
}

@Composable
private fun SuHeaderFactCopy.asDetectorFact() = DetectorFact(
    label = label.resolve(),
    value = value.resolve(),
    status = status,
)

@Composable
private fun SuDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<SuDetailRowCopy>,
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
                SuDetailRow(row = row)
                if (index < rows.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@Composable
private fun SuDetailRow(
    row: SuDetailRowCopy,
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
private fun SuImpactSection(
    title: String,
    icon: ImageVector,
    items: List<SuImpactCopy>,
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
                SuImpactRow(item = item)
            }
        }
    }
}

@Composable
private fun SuImpactRow(
    item: SuImpactCopy,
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
