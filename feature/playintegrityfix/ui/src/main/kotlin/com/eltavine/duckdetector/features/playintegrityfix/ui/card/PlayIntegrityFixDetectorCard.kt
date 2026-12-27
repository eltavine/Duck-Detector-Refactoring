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

package com.eltavine.duckdetector.features.playintegrityfix.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.CompareArrows
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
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
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixCardModel
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixDetailRowCopy
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixHeaderFact
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixHeaderFactCopy
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixHeaderFactModel
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixImpactCopy

@Composable
internal fun PlayIntegrityFixDetectorCard(
    model: PlayIntegrityFixCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = model.copy
    val title = copy.title.resolve()
    val subtitle = copy.subtitle.resolve()
    val verdict = copy.verdict.resolve()
    val summary = copy.summary.resolve()
    val spoofPropertiesTitle = copy.spoofPropertiesSectionTitle.resolve()
    val consistencyTitle = copy.consistencySectionTitle.resolve()
    val runtimeTracesTitle = copy.runtimeTracesSectionTitle.resolve()
    val impactTitle = copy.impactSectionTitle.resolve()
    val methodTitle = copy.methodSectionTitle.resolve()
    val scanTitle = copy.scanSummarySectionTitle.resolve()
    val propertyRows = copy.propertyRows
    val consistencyRows = copy.consistencyRows
    val nativeRows = copy.nativeRows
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
            leadingIcon = Icons.Rounded.VerifiedUser,
            modifier = modifier,
            headerFacts = {
                PlayIntegrityFixCollapsedOverview(model = model)
            },
        ) {
            DetectorSectionGroup {
                item(visible = propertyRows.isNotEmpty()) {
                    PlayIntegrityFixDetailSection(
                        title = spoofPropertiesTitle,
                        icon = Icons.Rounded.Shield,
                        rows = propertyRows,
                        showDivider = consistencyRows.isNotEmpty() || nativeRows.isNotEmpty() ||
                            impactItems.isNotEmpty() || methodRows.isNotEmpty() || scanRows.isNotEmpty(),
                    )
                }

                item(visible = consistencyRows.isNotEmpty()) {
                    PlayIntegrityFixDetailSection(
                        title = consistencyTitle,
                        icon = Icons.AutoMirrored.Rounded.CompareArrows,
                        rows = consistencyRows,
                        showDivider = nativeRows.isNotEmpty() || impactItems.isNotEmpty() ||
                            methodRows.isNotEmpty() || scanRows.isNotEmpty(),
                    )
                }

                item(visible = nativeRows.isNotEmpty()) {
                    PlayIntegrityFixDetailSection(
                        title = runtimeTracesTitle,
                        icon = Icons.Rounded.Memory,
                        rows = nativeRows,
                        showDivider = impactItems.isNotEmpty() || methodRows.isNotEmpty() || scanRows.isNotEmpty(),
                    )
                }

                item(visible = impactItems.isNotEmpty()) {
                    PlayIntegrityFixImpactSection(
                        title = impactTitle,
                        icon = Icons.Rounded.CrisisAlert,
                        items = impactItems,
                        showDivider = methodRows.isNotEmpty() || scanRows.isNotEmpty(),
                    )
                }

                item(visible = methodRows.isNotEmpty()) {
                    PlayIntegrityFixDetailSection(
                        title = methodTitle,
                        icon = Icons.Rounded.Search,
                        rows = methodRows,
                        showDivider = scanRows.isNotEmpty(),
                    )
                }

                item(visible = scanRows.isNotEmpty()) {
                    PlayIntegrityFixDetailSection(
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
private fun PlayIntegrityFixCollapsedOverview(
    model: PlayIntegrityFixCardModel,
) {
    val copyFacts = model.copy.headerFacts.associateBy { it.fact }
    val direct = model.headerFacts.firstOrNull { it.fact == PlayIntegrityFixHeaderFact.DIRECT } ?: return
    val review = model.headerFacts.firstOrNull { it.fact == PlayIntegrityFixHeaderFact.REVIEW } ?: return
    val props = model.headerFacts.firstOrNull { it.fact == PlayIntegrityFixHeaderFact.PROPS } ?: return
    val native = model.headerFacts.firstOrNull { it.fact == PlayIntegrityFixHeaderFact.NATIVE } ?: return

    DetectorFactPairsRow(
        topStart = direct.asDetectorFact(requireNotNull(copyFacts[direct.fact])),
        bottomStart = review.asDetectorFact(requireNotNull(copyFacts[review.fact])),
        topEnd = props.asDetectorFact(requireNotNull(copyFacts[props.fact])),
        bottomEnd = native.asDetectorFact(requireNotNull(copyFacts[native.fact])),
    )
}

@Composable
private fun PlayIntegrityFixHeaderFactModel.asDetectorFact(copy: PlayIntegrityFixHeaderFactCopy) = DetectorFact(
    label = copy.label.resolve(),
    value = copy.value.resolve(),
    status = status,
)

@Composable
private fun PlayIntegrityFixDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<PlayIntegrityFixDetailRowCopy>,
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
                PlayIntegrityFixDetailRow(row = row)
                if (index < rows.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@Composable
private fun PlayIntegrityFixDetailRow(
    row: PlayIntegrityFixDetailRowCopy,
) {
    DetectorDetailRowBlock(
        label = row.label.resolve(),
        value = row.value.resolve(),
        status = row.status,
        detail = row.detail.map { line -> line.resolve() }.joinToString("\n").ifEmpty { null },
        detailMonospace = row.detailMonospace,
    )
}

@Composable
private fun PlayIntegrityFixImpactSection(
    title: String,
    icon: ImageVector,
    items: List<PlayIntegrityFixImpactCopy>,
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
                PlayIntegrityFixImpactRow(item = item)
            }
        }
    }
}

@Composable
private fun PlayIntegrityFixImpactRow(
    item: PlayIntegrityFixImpactCopy,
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
