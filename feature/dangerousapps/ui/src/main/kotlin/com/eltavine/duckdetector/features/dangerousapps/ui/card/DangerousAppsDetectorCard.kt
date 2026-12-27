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

package com.eltavine.duckdetector.features.dangerousapps.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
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
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.components.toSectionSeverity
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsCardCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsCardModel
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsDetailRowCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFact
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFactCopy
import com.eltavine.duckdetector.features.dangerousapps.ui.DangerousAppsTargetsDialog

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun DangerousAppsDetectorCard(
    model: DangerousAppsCardModel,
    modifier: Modifier = Modifier,
) {
    var showTargetsDialog by rememberSaveable { mutableStateOf(false) }
    val copy = model.cardCopy

    CompositionLocalProvider(LocalDetectorCopyScope provides DetectorCopyScope.Resolved) {
        DangerousAppsTargetsDialog(
            show = showTargetsDialog,
            copy = copy.targetsDialog,
            onDismiss = { showTargetsDialog = false },
        )

        DetectorCardFrame(
            title = copy.title.resolve(),
            subtitle = copy.subtitle.resolve(),
            status = model.status,
            verdict = copy.verdict.resolve(),
            summary = copy.summary.resolve(),
            leadingIcon = Icons.Rounded.Apps,
            modifier = modifier,
            headerFacts = {
                DangerousAppsOverview(facts = copy.headerFacts)
            },
            footerActions = {
                DetectorActionButton(
                    label = copy.viewTargetsAction.resolve(),
                    icon = Icons.Rounded.Apps,
                    onClick = { showTargetsDialog = true },
                    modifier = Modifier.fillMaxWidth(),
                )
            },
        ) {
            copy.hmaAlert?.let { hmaAlert ->
                DangerousAppsHmaSection(
                    alert = hmaAlert,
                )
            }

            DetectorSectionGroup {
                item {
                    DetectorSectionFrame(
                        stateKey = "dangerousapps.packages",
                        title = copy.sections.packages.resolve(),
                        icon = Icons.Rounded.Shield,
                        severity = model.packageSectionSeverity?.toSectionSeverity(),
                    ) {
                        DangerousAppsPackageSection(copy = copy)
                    }
                }
                copy.packageHistory?.let { history ->
                    item {
                        DetectorSectionFrame(
                            stateKey = "dangerousapps.history",
                            title = copy.sections.history.resolve(),
                            icon = Icons.Rounded.Search,
                        ) {
                            DangerousAppsPackageHistorySection(history = history)
                        }
                    }
                }
                item(visible = copy.impactRows.isNotEmpty()) {
                    DangerousAppsDetailSection(
                        sectionKey = "dangerousapps.impact",
                        title = copy.sections.impact.resolve(),
                        icon = Icons.Rounded.CrisisAlert,
                        rows = copy.impactRows,
                        showDivider = copy.methodRows.isNotEmpty() || copy.contextRows.isNotEmpty(),
                    )
                }
                item(visible = copy.methodRows.isNotEmpty()) {
                    DangerousAppsDetailSection(
                        sectionKey = "dangerousapps.methods",
                        title = copy.sections.methods.resolve(),
                        icon = Icons.Rounded.Search,
                        rows = copy.methodRows,
                        showDivider = copy.contextRows.isNotEmpty(),
                    )
                }
                item(visible = copy.contextRows.isNotEmpty()) {
                    DangerousAppsDetailSection(
                        sectionKey = "dangerousapps.scan",
                        title = copy.sections.scan.resolve(),
                        icon = Icons.Rounded.Info,
                        rows = copy.contextRows,
                        showDivider = false,
                    )
                }
            }
        }
    }
}

@Composable
private fun DangerousAppsOverview(
    facts: List<DangerousAppsHeaderFactCopy>,
) {
    val runtime = facts.firstOrNull { it.fact == DangerousAppsHeaderFact.RUNTIME }
        ?: facts.firstOrNull { it.fact == DangerousAppsHeaderFact.TARGETS } ?: return
    val packageManager = facts.firstOrNull { it.fact == DangerousAppsHeaderFact.PM } ?: return
    val hits = facts.firstOrNull { it.fact == DangerousAppsHeaderFact.HITS } ?: return
    val hidden = facts.firstOrNull { it.fact == DangerousAppsHeaderFact.HIDDEN } ?: return

    DetectorFactPairsRow(
        topStart = runtime.asDetectorFact(),
        bottomStart = packageManager.asDetectorFact(),
        topEnd = hits.asDetectorFact(),
        bottomEnd = hidden.asDetectorFact(),
    )
}

@Composable
private fun DangerousAppsHeaderFactCopy.asDetectorFact() =
    DetectorFact(label = label.resolve(), value = value.resolve(), status = status)

@Composable
private fun DangerousAppsDetailSection(
    sectionKey: String,
    title: String,
    icon: ImageVector,
    rows: List<DangerousAppsDetailRowCopy>,
    showDivider: Boolean,
) {
    DetectorSectionFrame(
        stateKey = sectionKey,
        title = title,
        icon = icon,
        severity = highestSectionSeverity(rows.map { it.status }),
        showDivider = showDivider,
    ) {
        rows.forEachIndexed { index, row ->
            val detail = (listOfNotNull(row.detail?.resolve()) + row.detailAppendix.map { it.resolve() })
                .joinToString(" ")
                .ifEmpty { null }
            DetectorDetailRowBlock(
                label = row.label.resolve(),
                value = row.value.resolve(),
                status = row.status,
                detail = detail,
            )
            if (index < rows.lastIndex) DetectorHairline()
        }
    }
}
