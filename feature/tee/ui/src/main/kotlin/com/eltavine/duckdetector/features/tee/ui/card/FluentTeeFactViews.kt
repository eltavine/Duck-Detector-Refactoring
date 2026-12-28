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
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.features.tee.presentation.model.TeeHeaderFactModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeHighlightSignalModel
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveIcon
import io.github.xiaotong6666.uihelper.fluent.FluentFactGrid

internal enum class TeeStatusValuePlacement { Inline, Below, BelowScrollable, WrapInline }

internal fun teeStatusValuePlacement(
    inlineWidth: Int,
    fullWidth: Int,
    singleLineWidth: Int?,
    fitsTypicalWidth: Boolean,
): TeeStatusValuePlacement = when {
    singleLineWidth == null -> TeeStatusValuePlacement.WrapInline
    singleLineWidth <= inlineWidth -> TeeStatusValuePlacement.Inline
    singleLineWidth <= fullWidth -> TeeStatusValuePlacement.Below
    fitsTypicalWidth -> TeeStatusValuePlacement.BelowScrollable
    else -> TeeStatusValuePlacement.WrapInline
}

@Composable
internal fun FluentTeeSummaryGrid(
    verdict: TeeHeaderFactModel,
    tier: TeeHeaderFactModel,
    score: TeeHeaderFactModel,
    trust: TeeHeaderFactModel,
    rkpBadge: (@Composable () -> Unit)? = null,
) {
    FluentFactGrid(
        containerColor = DuckTheme.palette.groupedSurface,
        topStart = { FluentTeeSummaryCell(fact = verdict, modifier = it) },
        topEnd = { FluentTeeSummaryCell(fact = tier, modifier = it) },
        bottomStart = { FluentTeeSummaryCell(fact = score, modifier = it) },
        bottomEnd = { FluentTeeSummaryCell(fact = trust, trailingBadge = rkpBadge, modifier = it) },
        rowSeparator = { DetectorHairline() },
    )
}

@Composable
private fun FluentTeeSummaryCell(
    fact: TeeHeaderFactModel,
    modifier: Modifier = Modifier,
    trailingBadge: (@Composable () -> Unit)? = null,
) {
    val appearance = rememberStatusAppearance(fact.status)
    val label = fact.visibleLabel().resolve()
    val value = fact.visibleValue().resolve()
    val valueColor = when (fact.status.severity) {
        DetectionSeverity.DANGER, DetectionSeverity.WARNING -> appearance.iconTint
        DetectionSeverity.INFO -> if (fact.status.infoKind == InfoKind.ERROR) {
            appearance.iconTint
        } else {
            MaterialTheme.colorScheme.onSurface
        }
        DetectionSeverity.ALL_CLEAR -> MaterialTheme.colorScheme.onSurface
    }
    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                AdaptiveIcon(
                    imageVector = appearance.icon,
                    contentDescription = null,
                    tint = appearance.iconTint,
                    modifier = Modifier.size(13.dp),
                )
                WrapSafeText(
                    text = label,
                    style = DuckTypography.PanelCaption,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            trailingBadge?.invoke()
        }
        WrapSafeText(
            text = value,
            style = DuckTypography.PanelTitle,
            color = valueColor,
        )
    }
}

@Composable
internal fun FluentTeeStatusTable(
    rows: List<TeeHighlightSignalModel>,
    modifier: Modifier = Modifier,
) {
    val shape = MaterialTheme.shapes.large
    val textMeasurer = rememberTextMeasurer()
    val density = LocalDensity.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(DuckTheme.palette.groupedSurface, shape)
            .border(1.dp, MaterialTheme.colorScheme.outline, shape),
    ) {
        rows.forEachIndexed { index, row ->
            val appearance = rememberStatusAppearance(row.status)
            val isDanger = row.status.severity == DetectionSeverity.DANGER ||
                (row.status.severity == DetectionSeverity.INFO && row.status.infoKind == InfoKind.ERROR)
            val isWarning = row.status.severity == DetectionSeverity.WARNING
            val isAllClear = row.status.severity == DetectionSeverity.ALL_CLEAR
            val hasSemanticTint = isDanger || isWarning || isAllClear
            val labelColor = MaterialTheme.colorScheme.onSurfaceVariant
            val valueColor = if (hasSemanticTint) {
                appearance.iconTint
            } else {
                MaterialTheme.colorScheme.onSurface
            }
            val label = row.visibleLabel().resolve()
            val valueText = row.visibleValue().resolve()
            val labelStyle = MaterialTheme.typography.bodySmall.copy(
                fontSize = 12.5.sp,
                fontWeight = FontWeight.Normal,
            )
            val valueStyle = MaterialTheme.typography.bodySmall.copy(
                fontSize = 12.5.sp,
                fontWeight = FontWeight.Medium,
            )
            BoxWithConstraints(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
            ) {
                val gap = 8.dp
                val iconSlotPx = with(density) { (15.dp + 8.dp).roundToPx() }
                val labelMaxWidth = maxWidth * 0.38f
                val labelWidth = textMeasurer.measure(AnnotatedString(label), style = labelStyle, softWrap = false)
                    .size.width.coerceAtMost(with(density) { labelMaxWidth.roundToPx() }) + iconSlotPx
                val value = AnnotatedString(valueText)
                val valueLayout = textMeasurer.measure(value, style = valueStyle, softWrap = false)
                val singleLineWidth = valueLayout.size.width.takeIf { valueLayout.lineCount == 1 }
                val fullWidth = constraints.maxWidth
                val fitsTypicalWidth = if (singleLineWidth != null && singleLineWidth > fullWidth) {
                    // Keep a normally compact value on one line even on narrow screens or with large text.
                    // Long evidence still wraps rather than becoming a long horizontal scroll.
                    val regularValueWidth = if (density.fontScale > 1f) {
                        textMeasurer.measure(
                            value,
                            style = valueStyle,
                            softWrap = false,
                            density = Density(density.density),
                        ).size.width
                    } else {
                        singleLineWidth
                    }
                    regularValueWidth <= maxOf(fullWidth, with(density) { 320.dp.roundToPx() })
                } else {
                    false
                }
                val placement = teeStatusValuePlacement(
                    inlineWidth = (fullWidth - labelWidth - with(density) { gap.roundToPx() }).coerceAtLeast(0),
                    fullWidth = fullWidth,
                    singleLineWidth = singleLineWidth,
                    fitsTypicalWidth = fitsTypicalWidth,
                )
                val renderLabel: @Composable (Modifier) -> Unit = { labelModifier ->
                    Row(
                        modifier = labelModifier,
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        AdaptiveIcon(
                            imageVector = appearance.icon,
                            contentDescription = null,
                            tint = appearance.iconTint,
                            modifier = Modifier.size(15.dp),
                        )
                        WrapSafeText(
                            text = label,
                            style = labelStyle,
                            color = labelColor,
                            localize = false,
                        )
                    }
                }
                val renderSingleLineValue: @Composable (Modifier) -> Unit = { valueModifier ->
                    Text(
                        text = valueText,
                        modifier = valueModifier,
                        style = valueStyle,
                        color = valueColor,
                        textAlign = TextAlign.End,
                        softWrap = false,
                        maxLines = 1,
                    )
                }
                when (placement) {
                    TeeStatusValuePlacement.Inline, TeeStatusValuePlacement.WrapInline -> Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(gap),
                    ) {
                        renderLabel(Modifier.widthIn(max = labelMaxWidth))
                        if (placement == TeeStatusValuePlacement.Inline) {
                            renderSingleLineValue(Modifier.weight(1f))
                        } else {
                            WrapSafeText(
                                text = valueText,
                                modifier = Modifier.weight(1f),
                                style = valueStyle,
                                color = valueColor,
                                textAlign = TextAlign.End,
                                localize = false,
                            )
                        }
                    }
                    TeeStatusValuePlacement.Below, TeeStatusValuePlacement.BelowScrollable -> Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        renderLabel(Modifier)
                        if (placement == TeeStatusValuePlacement.BelowScrollable) {
                            Box(
                                modifier = Modifier.fillMaxWidth(),
                                contentAlignment = Alignment.CenterEnd,
                            ) {
                                renderSingleLineValue(Modifier.horizontalScroll(rememberScrollState()))
                            }
                        } else {
                            renderSingleLineValue(Modifier.fillMaxWidth())
                        }
                    }
                }
            }
            if (index < rows.lastIndex) {
                DetectorHairline()
            }
        }
    }
}
