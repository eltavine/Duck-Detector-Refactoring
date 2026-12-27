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

package com.eltavine.duckdetector.features.rootmanagers.ui.card

import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CrisisAlert
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Search
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorDetailRowBlock
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPairsRow
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.copyPlainTextToClipboard
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersCardModel
import com.eltavine.duckdetector.features.rootmanagers.presentation.model.RootManagersDetailRowCopy
import com.eltavine.duckdetector.features.rootmanagers.ui.R
import com.eltavine.duckdetector.core.ui.R as CoreUiR

@Composable
internal fun RootManagersDetectorCard(
    model: RootManagersCardModel,
    modifier: Modifier = Modifier,
) {
    val copy = model.cardCopy
    val title = copy.title.resolve()
    val subtitle = copy.subtitle.resolve()
    val verdict = copy.verdict.resolve()
    val summary = copy.summary.resolve()
    CompositionLocalProvider(
        LocalDetectorCopyScope provides DetectorCopyScope.Resolved,
    ) {
        DetectorCardFrame(
            title = title,
            subtitle = subtitle,
            status = model.status,
            verdict = verdict,
            summary = summary,
            leadingIcon = Icons.Rounded.Policy,
            modifier = modifier,
            headerFacts = { RootManagersOverview(copy.headerFacts) },
        ) {
            DetectorSectionGroup {
                item(visible = copy.entryRows.isNotEmpty()) {
                    RootManagersRowSection(
                        sectionKey = "rootmanagers.matches",
                        title = copy.sections.matches.resolve(),
                        icon = Icons.Rounded.Search,
                        rows = copy.entryRows,
                        showDivider = copy.profileRows.isNotEmpty() || copy.impactRows.isNotEmpty() ||
                            copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }
                item(visible = copy.profileRows.isNotEmpty()) {
                    RootManagersRowSection(
                        sectionKey = "rootmanagers.profiles",
                        title = copy.sections.profiles.resolve(),
                        icon = Icons.Rounded.Policy,
                        rows = copy.profileRows,
                        showDivider = copy.impactRows.isNotEmpty() || copy.methodRows.isNotEmpty() ||
                            copy.scanRows.isNotEmpty(),
                    )
                }
                item(visible = copy.impactRows.isNotEmpty()) {
                    RootManagersRowSection(
                        sectionKey = "rootmanagers.impact",
                        title = copy.sections.impact.resolve(),
                        icon = Icons.Rounded.CrisisAlert,
                        rows = copy.impactRows,
                        showDivider = copy.methodRows.isNotEmpty() || copy.scanRows.isNotEmpty(),
                    )
                }
                item(visible = copy.methodRows.isNotEmpty()) {
                    RootManagersRowSection(
                        sectionKey = "rootmanagers.methods",
                        title = copy.sections.methods.resolve(),
                        icon = Icons.Rounded.Search,
                        rows = copy.methodRows,
                        showDivider = copy.scanRows.isNotEmpty(),
                    )
                }
                item(visible = copy.scanRows.isNotEmpty()) {
                    RootManagersRowSection(
                        sectionKey = "rootmanagers.scan",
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
private fun RootManagersRowSection(
    sectionKey: String,
    title: String,
    icon: ImageVector,
    rows: List<RootManagersDetailRowCopy>,
    showDivider: Boolean,
) {
    if (rows.isEmpty()) {
        return
    }
    DetectorSectionFrame(
        stateKey = sectionKey,
        title = title,
        icon = icon,
        severity = highestSectionSeverity(rows.map { row -> row.status }),
        showDivider = showDivider,
    ) {
        rows.forEachIndexed { index, row ->
            RootManagersDetailRow(row)
            if (index < rows.lastIndex) {
                DetectorHairline()
            }
        }
    }
}

@Composable
private fun RootManagersDetailRow(
    row: RootManagersDetailRowCopy,
) {
    val context = LocalContext.current
    val clipboardLabel = stringResource(R.string.root_managers_diagnostic_clipboard_label)
    val copiedToast = stringResource(CoreUiR.string.tee_diagnostic_copied_toast)
    val copyText = row.hiddenCopyText
    val rowModifier = if (copyText != null) {
        Modifier.combinedClickable(
            interactionSource = remember { MutableInteractionSource() },
            indication = null,
            onClick = {},
            onDoubleClick = {
                // Keep every node's full detail off the visible card but one double tap away for
                // development, matching the other detectors' hidden-copy rows.
                copyPlainTextToClipboard(context, clipboardLabel, copyText, copiedToast)
            },
        )
    } else {
        Modifier
    }
    DetectorDetailRowBlock(
        label = row.label.resolve(),
        value = row.value.resolve(),
        status = row.status,
        modifier = rowModifier,
        detail = row.detail?.resolve(),
        detailMonospace = row.detailMonospace,
    )
}

@Composable
private fun RootManagersOverview(facts: List<RootManagersDetailRowCopy>) {
    if (facts.size != 4) return
    DetectorFactPairsRow(
        topStart = DetectorFact(facts[0].label.resolve(), facts[0].value.resolve(), facts[0].status),
        bottomStart = DetectorFact(facts[1].label.resolve(), facts[1].value.resolve(), facts[1].status),
        topEnd = DetectorFact(facts[2].label.resolve(), facts[2].value.resolve(), facts[2].status),
        bottomEnd = DetectorFact(facts[3].label.resolve(), facts[3].value.resolve(), facts[3].status),
    )
}
