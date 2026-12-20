/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.tee.ui.card

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.presentation.localizeDetectorCopy
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.features.tee.presentation.model.TeeHeaderFactModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeHighlightSignalModel
import io.github.xiaotong6666.uihelper.fluent.FluentStatusBackgrounds
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveVerticalDivider

@Composable
internal fun FluentTeeSummaryGrid(
    verdict: TeeHeaderFactModel,
    tier: TeeHeaderFactModel,
    score: TeeHeaderFactModel,
    trust: TeeHeaderFactModel,
) {
    val shape = RoundedCornerShape(4.dp)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(DuckTheme.palette.groupedInset, shape),
    ) {
        FluentTeeSummaryRow(left = verdict, right = tier)
        DetectorHairline()
        FluentTeeSummaryRow(left = score, right = trust)
    }
}

@Composable
private fun FluentTeeSummaryRow(
    left: TeeHeaderFactModel,
    right: TeeHeaderFactModel,
) {
    Row(
        modifier = Modifier.fillMaxWidth().height(IntrinsicSize.Min),
        verticalAlignment = Alignment.Top,
    ) {
        FluentTeeSummaryCell(fact = left, modifier = Modifier.weight(1f))
        AdaptiveVerticalDivider()
        FluentTeeSummaryCell(fact = right, modifier = Modifier.weight(1f))
    }
}

@Composable
private fun FluentTeeSummaryCell(
    fact: TeeHeaderFactModel,
    modifier: Modifier = Modifier,
) {
    val valueColor = when (fact.status.severity) {
        DetectionSeverity.DANGER -> rememberStatusAppearance(fact.status).iconTint
        DetectionSeverity.WARNING -> rememberStatusAppearance(fact.status).iconTint
        DetectionSeverity.INFO -> if (fact.status.infoKind == InfoKind.ERROR) {
            rememberStatusAppearance(fact.status).iconTint
        } else {
            MaterialTheme.colorScheme.onSurface
        }
        DetectionSeverity.ALL_CLEAR -> MaterialTheme.colorScheme.onSurface
    }
    Column(
        modifier = modifier.padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        WrapSafeText(
            text = localizeDetectorCopy(fact.label),
            style = DuckTypography.PanelCaption,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        WrapSafeText(
            text = localizeDetectorCopy(fact.value),
            style = DuckTypography.PanelTitle,
            color = valueColor,
        )
    }
}

private fun isTeePathIssueLabel(label: String): Boolean =
    label.contains("certificate path", ignoreCase = true) ||
        label.contains("certificate validity", ignoreCase = true)

/** Keep the same highlighted fields as other skins; only the placement of path issues differs. */
internal fun splitFluentTeeHighlights(
    highlights: List<TeeHighlightSignalModel>,
): Pair<List<TeeHighlightSignalModel>, List<TeeHighlightSignalModel>> =
    highlights.partition { isTeePathIssueLabel(it.label) }

internal fun fluentTeeSummaryNote(summary: String, pathBlocks: List<TeeHighlightSignalModel>): String {
    // Only omit the entire note if a visible block already conveys it with its own severity.
    val note = summary.normalizedTeeNote()
    val covered = pathBlocks.any { signal ->
        val value = signal.value.normalizedTeeNote()
        val label = signal.label.trim()
        val suffix = if (label.isNotEmpty() && note.startsWith(label)) {
            note.substring(label.length).trimStart()
        } else {
            ""
        }
        val hasLabel = suffix.startsWith(':') || suffix.startsWith('：')
        value.isNotEmpty() && (note == value || (hasLabel && suffix.drop(1).trimStart() == value))
    }
    return if (covered) "" else summary
}

private fun String.normalizedTeeNote(): String = trim().let { text ->
    if (text.endsWith('.') || text.endsWith('。')) text.dropLast(1).trimEnd() else text
}

@Composable
internal fun FluentTeePathBlock(
    signal: TeeHighlightSignalModel,
    modifier: Modifier = Modifier,
) {
    val shape = RoundedCornerShape(4.dp)
    val palette = DuckTheme.palette
    val bgColor = when (signal.status.severity) {
        DetectionSeverity.DANGER -> FluentStatusBackgrounds.critical
        DetectionSeverity.WARNING -> FluentStatusBackgrounds.caution
        DetectionSeverity.ALL_CLEAR -> FluentStatusBackgrounds.success
        DetectionSeverity.INFO -> palette.groupedInset
    }
    val isAlert = signal.status.severity == DetectionSeverity.DANGER ||
        signal.status.severity == DetectionSeverity.WARNING
    val tint = rememberStatusAppearance(signal.status).iconTint
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(bgColor, shape)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        WrapSafeText(
            text = signal.label,
            style = MaterialTheme.typography.labelMedium.copy(
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
            ),
            color = if (isAlert) tint else MaterialTheme.colorScheme.onSurface,
        )
        WrapSafeText(
            text = signal.value,
            style = MaterialTheme.typography.bodySmall.copy(
                fontSize = 12.5.sp,
                lineHeight = 18.sp,
            ),
            color = if (isAlert) tint else MaterialTheme.colorScheme.onSurfaceVariant,
            localize = false,
        )
    }
}

@Composable
internal fun FluentTeeStatusTable(
    rows: List<TeeHighlightSignalModel>,
    modifier: Modifier = Modifier,
) {
    val shape = RoundedCornerShape(4.dp)
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(DuckTheme.palette.groupedInset, shape),
    ) {
        rows.forEachIndexed { index, row ->
            val appearance = rememberStatusAppearance(row.status)
            val isDanger = row.status.severity == DetectionSeverity.DANGER ||
                (row.status.severity == DetectionSeverity.INFO && row.status.infoKind == InfoKind.ERROR)
            val isWarning = row.status.severity == DetectionSeverity.WARNING
            val isAllClear = row.status.severity == DetectionSeverity.ALL_CLEAR
            val hasSemanticTint = isDanger || isWarning || isAllClear
            val rowBg = when {
                isDanger -> FluentStatusBackgrounds.critical
                isWarning -> FluentStatusBackgrounds.caution
                isAllClear -> FluentStatusBackgrounds.success
                else -> Color.Transparent
            }
            val labelColor = if (hasSemanticTint) {
                appearance.iconTint
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            }
            val valueColor = if (hasSemanticTint) {
                appearance.iconTint
            } else {
                MaterialTheme.colorScheme.onSurface
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(rowBg)
                    .padding(horizontal = 12.dp, vertical = 9.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                WrapSafeText(
                    text = row.label,
                    modifier = Modifier.weight(0.38f),
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontSize = 12.5.sp,
                        fontWeight = if (hasSemanticTint) FontWeight.Medium else FontWeight.Normal,
                    ),
                    color = labelColor,
                )
                WrapSafeText(
                    text = row.value,
                    modifier = Modifier.weight(0.62f),
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Medium,
                    ),
                    color = valueColor,
                    textAlign = TextAlign.End,
                    localize = false,
                )
            }
            if (index < rows.lastIndex) {
                DetectorHairline()
            }
        }
    }
}
