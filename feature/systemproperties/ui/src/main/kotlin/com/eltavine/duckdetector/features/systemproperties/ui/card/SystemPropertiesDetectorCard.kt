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

package com.eltavine.duckdetector.features.systemproperties.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.CompareArrows
import androidx.compose.material.icons.automirrored.rounded.FactCheck
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.SettingsSuggest
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.ViewInAr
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
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesFactCopy
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesImpactCopy
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesRowCopy
import com.eltavine.duckdetector.features.systemproperties.presentation.model.SystemPropertiesCardModel

@Composable
internal fun SystemPropertiesDetectorCard(
    model: SystemPropertiesCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = model.cardCopy
    CompositionLocalProvider(LocalDetectorCopyScope provides DetectorCopyScope.Resolved) {
        DetectorCardFrame(
            title = copy.title.resolve(),
            subtitle = copy.subtitle.resolve(),
            status = model.status,
            verdict = copy.verdict.resolve(),
            summary = copy.summary.resolve(),
            leadingIcon = Icons.Rounded.SettingsSuggest,
            modifier = modifier,
            headerFacts = {
                SystemPropertiesCollapsedOverview(facts = copy.headerFacts)
            },
        ) {
            DetectorSectionGroup {
                item(visible = copy.coreRows.isNotEmpty()) {
                    SystemPropertiesDetailSection(
                        title = copy.sections.securityRuntime.resolve(),
                        icon = Icons.Rounded.Shield,
                        rows = copy.coreRows,
                        showDivider = copy.bootRows.isNotEmpty() || copy.buildRows.isNotEmpty() ||
                            copy.sourceRows.isNotEmpty() || copy.consistencyRows.isNotEmpty() ||
                            copy.infoRows.isNotEmpty() || copy.impactItems.isNotEmpty() ||
                            copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.bootRows.isNotEmpty()) {
                    SystemPropertiesDetailSection(
                        title = copy.sections.verifiedBoot.resolve(),
                        icon = Icons.Rounded.VerifiedUser,
                        rows = copy.bootRows,
                        showDivider = copy.buildRows.isNotEmpty() || copy.sourceRows.isNotEmpty() ||
                            copy.consistencyRows.isNotEmpty() || copy.infoRows.isNotEmpty() ||
                            copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.buildRows.isNotEmpty()) {
                    SystemPropertiesDetailSection(
                        title = copy.sections.buildProfile.resolve(),
                        icon = Icons.Rounded.ViewInAr,
                        rows = copy.buildRows,
                        showDivider = copy.sourceRows.isNotEmpty() || copy.consistencyRows.isNotEmpty() ||
                            copy.infoRows.isNotEmpty() || copy.impactItems.isNotEmpty() ||
                            copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.sourceRows.isNotEmpty()) {
                    SystemPropertiesDetailSection(
                        title = copy.sections.sourceConsistency.resolve(),
                        icon = Icons.AutoMirrored.Rounded.CompareArrows,
                        rows = copy.sourceRows,
                        showDivider = copy.consistencyRows.isNotEmpty() || copy.infoRows.isNotEmpty() ||
                            copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.consistencyRows.isNotEmpty()) {
                    SystemPropertiesDetailSection(
                        title = copy.sections.crossCheckRules.resolve(),
                        icon = Icons.AutoMirrored.Rounded.FactCheck,
                        rows = copy.consistencyRows,
                        showDivider = copy.infoRows.isNotEmpty() || copy.impactItems.isNotEmpty() ||
                            copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.infoRows.isNotEmpty()) {
                    SystemPropertiesDetailSection(
                        title = copy.sections.deviceInfo.resolve(),
                        icon = Icons.Rounded.Fingerprint,
                        rows = copy.infoRows,
                        showDivider = copy.impactItems.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.impactItems.isNotEmpty()) {
                    SystemPropertiesImpactSection(
                        title = copy.sections.impact.resolve(),
                        icon = Icons.Rounded.CrisisAlert,
                        items = copy.impactItems,
                        showDivider = copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.methodRows.isNotEmpty()) {
                    SystemPropertiesDetailSection(
                        title = copy.sections.detectionMethods.resolve(),
                        icon = Icons.Rounded.Search,
                        rows = copy.methodRows,
                        showDivider = copy.scanRows.isNotEmpty(),
                    )
                }

                item(visible = copy.scanRows.isNotEmpty()) {
                    SystemPropertiesDetailSection(
                        title = copy.sections.scanSummary.resolve(),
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
private fun SystemPropertiesCollapsedOverview(
    facts: List<SystemPropertiesFactCopy>,
) {
    val critical = facts.getOrNull(0) ?: return
    val review = facts.getOrNull(1) ?: return
    val boot = facts.getOrNull(2) ?: return
    val build = facts.getOrNull(3) ?: return

    DetectorFactPairsRow(
        topStart = critical.asDetectorFact(),
        bottomStart = review.asDetectorFact(),
        topEnd = boot.asDetectorFact(),
        bottomEnd = build.asDetectorFact(),
    )
}

@Composable
private fun SystemPropertiesFactCopy.asDetectorFact() =
    DetectorFact(label = label.resolve(), value = value.resolve(), status = status)

@Composable
private fun SystemPropertiesDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<SystemPropertiesRowCopy>,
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
                SystemPropertiesDetailRow(row = row)
                if (index < rows.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@Composable
private fun SystemPropertiesDetailRow(
    row: SystemPropertiesRowCopy,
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
private fun SystemPropertiesImpactSection(
    title: String,
    icon: ImageVector,
    items: List<SystemPropertiesImpactCopy>,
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
                SystemPropertiesImpactRow(item = item)
            }
        }
    }
}

@Composable
private fun SystemPropertiesImpactRow(
    item: SystemPropertiesImpactCopy,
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
