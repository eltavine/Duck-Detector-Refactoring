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

package com.eltavine.duckdetector.features.lsposed.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountTree
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Extension
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.DetectorActionButton
import com.eltavine.duckdetector.core.ui.heapExportOnDoubleTap
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPair
import com.eltavine.duckdetector.core.ui.components.DetectorFactPairsRow
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorImpactRow
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedCardModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedHeaderFactCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedDetailRowModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedHeaderFact
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedHeaderFactModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedImpactItemModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedRowCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedRowIcon
import com.eltavine.duckdetector.features.lsposed.ui.LSPosedClassLoaderDialog
import com.eltavine.duckdetector.features.lsposed.ui.R

@Composable
internal fun LSPosedDetectorCard(
    model: LSPosedCardModel,
    modifier: Modifier = Modifier,
) {
    var showCensusDialog by rememberSaveable { mutableStateOf(false) }
    val copy = model.copy ?: return
    CompositionLocalProvider(
        LocalDetectorCopyScope provides DetectorCopyScope.Resolved,
    ) {

    LSPosedClassLoaderDialog(
        show = showCensusDialog,
        overview = model.classLoaderOverview,
        onDismiss = { showCensusDialog = false },
    )

    DetectorCardFrame(
        title = copy.title.resolve(),
        subtitle = copy.subtitle.resolve(),
        status = model.status,
        verdict = copy.verdict.resolve(),
        summary = copy.summary.resolve(),
        leadingIcon = Icons.Rounded.Extension,
        miuixLeadingPainter = painterResource(R.drawable.ic_lsposed_miuix),
        modifier = modifier,
        headerFacts = {
            LSPosedCollapsedOverview(model = model)
        },
        footerActions = {
            if (model.classLoaderOverview.visible) {
                DetectorActionButton(
                    label = copy.classLoader.censusOpenAction.resolve(),
                    icon = Icons.Rounded.Layers,
                    onClick = { showCensusDialog = true },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
    ) {
        DetectorSectionGroup {
            item(visible = model.classLoaderOverview.visible) {
                LSPosedClassLoaderSection(
                    overview = model.classLoaderOverview,
                    title = copy.sections.classLoaderCensus.resolve(),
                    showDivider = model.runtimeRows.isNotEmpty() || model.binderRows.isNotEmpty() ||
                        model.packageRows.isNotEmpty() || model.policyRows.isNotEmpty() ||
                        model.nativeRows.isNotEmpty() || model.impactItems.isNotEmpty() ||
                        model.methodRows.isNotEmpty() || model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.runtimeRows.isNotEmpty()) {
                LSPosedDetailSection(
                    title = copy.sections.runtimeChecks.resolve(),
                    icon = Icons.Rounded.BugReport,
                    rows = model.runtimeRows,
                    copyRows = copy.runtimeRows,
                    showDivider = model.binderRows.isNotEmpty() || model.packageRows.isNotEmpty() ||
                        model.policyRows.isNotEmpty() || model.nativeRows.isNotEmpty() || model.impactItems.isNotEmpty() ||
                        model.methodRows.isNotEmpty() || model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.binderRows.isNotEmpty()) {
                LSPosedDetailSection(
                    title = copy.sections.binderServices.resolve(),
                    icon = Icons.Rounded.AccountTree,
                    rows = model.binderRows,
                    copyRows = copy.binderRows,
                    showDivider = model.packageRows.isNotEmpty() || model.policyRows.isNotEmpty() ||
                        model.nativeRows.isNotEmpty() || model.impactItems.isNotEmpty() || model.methodRows.isNotEmpty() ||
                        model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.packageRows.isNotEmpty()) {
                LSPosedDetailSection(
                    title = copy.sections.packagesModules.resolve(),
                    icon = Icons.Rounded.Apps,
                    rows = model.packageRows,
                    copyRows = copy.packageRows,
                    showDivider = model.policyRows.isNotEmpty() || model.nativeRows.isNotEmpty() ||
                        model.impactItems.isNotEmpty() || model.methodRows.isNotEmpty() || model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.policyRows.isNotEmpty()) {
                LSPosedDetailSection(
                    title = copy.sections.seLinuxPolicy.resolve(),
                    icon = Icons.Rounded.Security,
                    rows = model.policyRows,
                    copyRows = copy.policyRows,
                    showDivider = model.nativeRows.isNotEmpty() || model.impactItems.isNotEmpty() ||
                        model.methodRows.isNotEmpty() || model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.nativeRows.isNotEmpty()) {
                LSPosedDetailSection(
                    title = copy.sections.nativeTraces.resolve(),
                    icon = Icons.Rounded.Memory,
                    rows = model.nativeRows,
                    copyRows = copy.nativeRows,
                    showDivider = model.impactItems.isNotEmpty() || model.methodRows.isNotEmpty() || model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.impactItems.isNotEmpty()) {
                LSPosedImpactSection(
                    title = copy.sections.impact.resolve(),
                    icon = Icons.Rounded.CrisisAlert,
                    items = model.impactItems,
                    copyItems = copy.impactItems,
                    showDivider = model.methodRows.isNotEmpty() || model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.methodRows.isNotEmpty()) {
                LSPosedDetailSection(
                    title = copy.sections.detectionMethods.resolve(),
                    icon = Icons.Rounded.Search,
                    rows = model.methodRows,
                    copyRows = copy.methodRows,
                    showDivider = model.scanRows.isNotEmpty(),
                )
            }
            item(visible = model.scanRows.isNotEmpty()) {
                LSPosedDetailSection(
                    title = copy.sections.scanSummary.resolve(),
                    icon = Icons.Rounded.Info,
                    rows = model.scanRows,
                    copyRows = copy.scanRows,
                    showDivider = false,
                )
            }
        }
    }
    }
}

@Composable
private fun LSPosedCollapsedOverview(
    model: LSPosedCardModel,
) {
    val facts = model.headerFacts
    val copies = model.copy?.headerFacts ?: return
    val critical = facts.firstOrNull { it.fact == LSPosedHeaderFact.CRITICAL } ?: return
    val review = facts.firstOrNull { it.fact == LSPosedHeaderFact.REVIEW } ?: return
    val bridge = facts.firstOrNull { it.fact == LSPosedHeaderFact.BRIDGE } ?: return
    val packages = facts.firstOrNull { it.fact == LSPosedHeaderFact.PACKAGES } ?: return
    fun copyFor(fact: LSPosedHeaderFact): LSPosedHeaderFactCopy =
        copies.first { it.fact == fact }

    DetectorFactPairsRow(
        topStart = critical.asDetectorFact(copyFor(LSPosedHeaderFact.CRITICAL)),
        bottomStart = review.asDetectorFact(copyFor(LSPosedHeaderFact.REVIEW)),
        topEnd = bridge.asDetectorFact(copyFor(LSPosedHeaderFact.BRIDGE)),
        bottomEnd = packages.asDetectorFact(copyFor(LSPosedHeaderFact.PACKAGES)),
    )
}

@Composable
private fun LSPosedHeaderFactModel.asDetectorFact(copy: LSPosedHeaderFactCopy) =
    DetectorFact(label = copy.label.resolve(), value = copy.value.resolve(), status = status)

@Composable
private fun LSPosedDetailSection(
    title: String,
    icon: ImageVector,
    rows: List<LSPosedDetailRowModel>,
    copyRows: List<LSPosedRowCopy>,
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
                LSPosedDetailRow(row = row, copy = copyRows[index])
                if (index < rows.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@Composable
private fun LSPosedDetailRow(
    row: LSPosedDetailRowModel,
    copy: LSPosedRowCopy,
) {
    val appearance = rememberStatusAppearance(row.status)
    DetectorDetailRowBlock(
        modifier = if (row.canExportHeap) Modifier.heapExportOnDoubleTap() else Modifier,
        label = copy.label.resolve(),
        value = copy.value.resolve(),
        status = row.status,
        detail = copy.detail?.resolve() ?: "",
        detailMonospace = row.detailMonospace,
        statusIcon = rowIcon(row, appearance.icon),
    )
}

@Composable
private fun LSPosedImpactSection(
    title: String,
    icon: ImageVector,
    items: List<LSPosedImpactItemModel>,
    copyItems: List<com.eltavine.duckdetector.core.copy.UiText>,
    showDivider: Boolean = true,
) {
    DetectorSectionFrame(
        title = title,
        icon = icon,
        severity = highestSectionSeverity(items.map { it.status }),
        showDivider = showDivider,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            items.forEachIndexed { index, item ->
                LSPosedImpactRow(item = item, copy = copyItems[index])
            }
        }
    }
}

@Composable
private fun LSPosedImpactRow(
    item: LSPosedImpactItemModel,
    copy: com.eltavine.duckdetector.core.copy.UiText,
) {
    DetectorImpactRow(
        status = item.status,
        text = copy.resolve(),
    )
}

private fun rowIcon(
    row: LSPosedDetailRowModel,
    fallback: ImageVector,
): ImageVector {
    return when (row.icon) {
        LSPosedRowIcon.BRIDGE -> Icons.Rounded.AccountTree
        LSPosedRowIcon.PACKAGE -> Icons.Rounded.Apps
        LSPosedRowIcon.MEMORY -> Icons.Rounded.Memory
        LSPosedRowIcon.POLICY -> Icons.Rounded.Security
        LSPosedRowIcon.HOOK -> Icons.Rounded.BugReport
        null -> fallback
    }
}
