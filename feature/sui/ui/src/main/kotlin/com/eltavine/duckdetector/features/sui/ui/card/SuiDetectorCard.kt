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
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.presentation.copy.SuiHeaderFactCopy
import com.eltavine.duckdetector.features.sui.presentation.model.SuiCardModel
import com.eltavine.duckdetector.features.sui.presentation.model.SuiHeaderFact

@Composable
internal fun SuiDetectorCard(model: SuiCardModel, modifier: Modifier = Modifier) {
    val copy = model.copy
    CompositionLocalProvider(
        LocalDetectorCopyScope provides DetectorCopyScope.Resolved,
    ) {
        DetectorCardFrame(
            title = copy.title.resolve(),
            subtitle = copy.subtitle.resolve(),
            status = model.status,
            verdict = copy.verdict.resolve(),
            summary = copy.summary.resolve(),
            leadingIcon = Icons.Rounded.AccountTree,
            modifier = modifier,
            headerFacts = { SuiCollapsedOverview(copy.headerFacts) },
        ) {
            DetectorSectionGroup {
                copy.sections.forEachIndexed { index, section ->
                    item {
                        DetectorSectionFrame(
                            title = section.title.resolve(),
                            icon = section.group.icon(),
                            severity = highestSectionSeverity(section.rows.map { it.status }),
                            stateKey = "sui." + section.group.name,
                            showDivider = index < copy.sections.lastIndex,
                        ) {
                            section.rows.forEachIndexed { rowIndex, row ->
                                DetectorDetailRowBlock(
                                    label = row.label.resolve(),
                                    value = row.value.resolve(),
                                    status = row.status,
                                    detail = row.detail?.resolve(),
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
}

@Composable
private fun SuiCollapsedOverview(headerFacts: List<SuiHeaderFactCopy>) {
    val facts = headerFacts.associateBy { it.fact }
    val critical = facts[SuiHeaderFact.CRITICAL] ?: return
    val review = facts[SuiHeaderFact.REVIEW] ?: return
    val binder = facts[SuiHeaderFact.BINDER] ?: return
    val coverage = facts[SuiHeaderFact.COVERAGE] ?: return
    DetectorFactPairsRow(
        topStart = critical.asFact(),
        bottomStart = review.asFact(),
        topEnd = binder.asFact(),
        bottomEnd = coverage.asFact(),
    )
}

@Composable
private fun SuiHeaderFactCopy.asFact() = DetectorFact(label.resolve(), value.resolve(), status)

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
