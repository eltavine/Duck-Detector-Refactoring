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

package com.eltavine.duckdetector.features.sui.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.SyncAlt
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import com.eltavine.duckdetector.features.sui.ui.R
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPair
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.presentation.model.SuiCardModel
import com.eltavine.duckdetector.features.sui.presentation.model.SuiHeaderFact
import com.eltavine.duckdetector.features.sui.presentation.model.SuiHeaderFactModel

@Composable
internal fun SuiDetectorCard(model: SuiCardModel, modifier: Modifier = Modifier) {
    DetectorCardFrame(
        title = model.title,
        subtitle = model.subtitle,
        status = model.status,
        verdict = model.verdict,
        summary = model.summary,
        leadingIcon = Icons.Rounded.AccountTree,
        modifier = modifier,
        headerFacts = { SuiCollapsedOverview(model) },
    ) {
        DetectorSectionGroup {
            model.sections.forEachIndexed { index, section ->
                item {
                    DetectorSectionFrame(
                        title = stringResource(section.group.titleResource()),
                        icon = section.group.icon(),
                        severity = highestSectionSeverity(section.rows.map { it.status }),
                        stateKey = "sui." + section.group.name,
                        showDivider = index < model.sections.lastIndex,
                    ) {
                        section.rows.forEachIndexed { rowIndex, row ->
                            DetectorDetailRowBlock(
                                label = row.label,
                                value = row.value,
                                status = row.status,
                                detail = row.detail,
                                detailMonospace = row.detailMonospace,
                            )
                            if (rowIndex < section.rows.lastIndex) DetectorHairline()
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SuiCollapsedOverview(model: SuiCardModel) {
    val facts = model.headerFacts.associateBy { it.fact }
    val critical = facts[SuiHeaderFact.CRITICAL] ?: return
    val review = facts[SuiHeaderFact.REVIEW] ?: return
    val binder = facts[SuiHeaderFact.BINDER] ?: return
    val coverage = facts[SuiHeaderFact.COVERAGE] ?: return
    Row(
        modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.Top,
    ) {
        DetectorFactPair(critical.asFact(), review.asFact(), Modifier.weight(1f))
        DetectorFactPair(binder.asFact(), coverage.asFact(), Modifier.weight(1f))
    }
}

private fun SuiHeaderFactModel.asFact() = DetectorFact(label, value, status)

private fun SuiSignalGroup.icon(): ImageVector = when (this) {
    SuiSignalGroup.BINDER -> Icons.Rounded.AccountTree
    SuiSignalGroup.TIMING -> Icons.Rounded.Timer
    SuiSignalGroup.MOUNTS -> Icons.Rounded.Storage
    SuiSignalGroup.FILES -> Icons.Rounded.FolderZip
    SuiSignalGroup.PROCESS -> Icons.Rounded.Memory
    SuiSignalGroup.PACKAGES -> Icons.Rounded.Apps
    SuiSignalGroup.ENVIRONMENT -> Icons.Rounded.Security
    SuiSignalGroup.DIAGNOSTICS -> Icons.Rounded.SyncAlt
    SuiSignalGroup.COVERAGE -> Icons.Rounded.Info
}

private fun SuiSignalGroup.titleResource(): Int = when (this) {
    SuiSignalGroup.BINDER -> R.string.sui_section_binder
    SuiSignalGroup.TIMING -> R.string.sui_section_timing
    SuiSignalGroup.MOUNTS -> R.string.sui_section_mounts
    SuiSignalGroup.FILES -> R.string.sui_section_files
    SuiSignalGroup.PROCESS -> R.string.sui_section_process
    SuiSignalGroup.PACKAGES -> R.string.sui_section_packages
    SuiSignalGroup.ENVIRONMENT -> R.string.sui_section_environment
    SuiSignalGroup.DIAGNOSTICS -> R.string.sui_section_diagnostics
    SuiSignalGroup.COVERAGE -> R.string.sui_section_coverage
}
