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

package com.eltavine.duckdetector.features.tee.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Details
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.ShapeTokens
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSecondaryCopyKey
import com.eltavine.duckdetector.features.tee.ui.copy.resolveTeeCopy
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveMetricChip
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveText
import io.github.xiaotong6666.uihelper.miuix.primitive.MiuixHeaderContentCard
import io.github.xiaotong6666.uihelper.miuix.primitive.MiuixInsetTextPanel
import io.github.xiaotong6666.uihelper.miuix.primitive.MiuixMetricItem
import io.github.xiaotong6666.uihelper.miuix.primitive.MiuixMetricSummaryCard
import io.github.xiaotong6666.uihelper.miuix.primitive.MiuixSectionTitle

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun TeeDetailsDialog(
    show: Boolean,
    exportText: String,
    certificateCount: Int,
    onDismiss: () -> Unit,
) {
    val lineCount = remember(exportText) {
        exportText.lineSequence().count { it.isNotBlank() }
    }

    TeeDialogFrame(
        show = show,
        title = resolveTeeCopy(TeeSecondaryCopyKey.DETAILS_TITLE),
        subtitle = resolveTeeCopy(TeeSecondaryCopyKey.DETAILS_SUMMARY),
        icon = Icons.Rounded.Details,
        onDismiss = onDismiss,
        heroContent = {
            AdaptiveContent(
                material = {
                    TeeDetailsMaterialHero(
                        lineCount = lineCount,
                        certificateCount = certificateCount,
                    )
                },
                miuix = {},
            )
        },
    ) {
        AdaptiveContent(
            material = {
                TeeDetailsMaterialBody(exportText = exportText)
            },
            miuix = {
                TeeDetailsMiuixContent(
                    exportText = exportText,
                    lineCount = lineCount,
                    certificateCount = certificateCount,
                )
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TeeDetailsMaterialHero(
    lineCount: Int,
    certificateCount: Int,
) {
    TeeDialogSurface(tone = TeeDialogTone.High) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            WrapSafeText(
                text = resolveTeeCopy(TeeSecondaryCopyKey.SNAPSHOT_TITLE),
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            WrapSafeText(
                text = resolveTeeCopy(TeeSecondaryCopyKey.SNAPSHOT_SUMMARY),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                AdaptiveMetricChip(
                    icon = Icons.Rounded.Details,
                    label = resolveTeeCopy(TeeSecondaryCopyKey.METRIC_LINES),
                    value = lineCount.toString(),
                    materialShape = ShapeTokens.CornerLarge,
                    iconTint = MaterialTheme.colorScheme.primary,
                    labelStyle = MaterialTheme.typography.labelSmall,
                    valueStyle = MaterialTheme.typography.labelLarge,
                    labelColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    valueColor = MaterialTheme.colorScheme.onSurface,
                )
                AdaptiveMetricChip(
                    icon = Icons.Rounded.VerifiedUser,
                    label = resolveTeeCopy(TeeSecondaryCopyKey.METRIC_CERTIFICATES),
                    value = certificateCount.toString(),
                    materialShape = ShapeTokens.CornerLarge,
                    iconTint = MaterialTheme.colorScheme.primary,
                    labelStyle = MaterialTheme.typography.labelSmall,
                    valueStyle = MaterialTheme.typography.labelLarge,
                    labelColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    valueColor = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
    }
}

@Composable
private fun TeeDetailsMaterialBody(exportText: String) {
    if (exportText.isBlank()) {
        TeeDialogSurface(tone = TeeDialogTone.Low) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 18.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                WrapSafeText(
                    text = resolveTeeCopy(TeeSecondaryCopyKey.NO_EXPORT),
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                WrapSafeText(
                    text = resolveTeeCopy(TeeSecondaryCopyKey.NO_EXPORT_SUMMARY),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        return
    }

    TeeDialogSurface(tone = TeeDialogTone.Low) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TeeDialogSurface(tone = TeeDialogTone.Highest, cornerRadius = 12.dp) {
                    DuckIcon(
                        imageVector = Icons.Rounded.Details,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier
                            .padding(8.dp)
                            .size(18.dp),
                    )
                }
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    WrapSafeText(
                        text = resolveTeeCopy(TeeSecondaryCopyKey.REPORT_BODY),
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    WrapSafeText(
                        text = resolveTeeCopy(TeeSecondaryCopyKey.REPORT_BODY_SUMMARY),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            TeeDialogSurface(tone = TeeDialogTone.High, cornerRadius = 12.dp) {
                SelectionContainer {
                    // Selection must copy the original export, without injected zero-width breaks.
                    AdaptiveText(
                        text = exportText,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 14.dp),
                        style = MaterialTheme.typography.bodySmall.copy(
                            fontFamily = FontFamily.Monospace,
                        ),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
            }
        }
    }
}

@Composable
private fun TeeDetailsMiuixContent(
    exportText: String,
    lineCount: Int,
    certificateCount: Int,
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(max = 440.dp),
        verticalArrangement = Arrangement.spacedBy(0.dp),
    ) {
        item(key = "overview-title") {
            MiuixSectionTitle(
                text = resolveTeeCopy(TeeSecondaryCopyKey.SECTION_OVERVIEW),
                topPadding = 0.dp,
            )
        }
        item(key = "overview-card") {
            MiuixMetricSummaryCard(
                metrics = listOf(
                    MiuixMetricItem(
                        value = lineCount.toString(),
                        label = resolveTeeCopy(TeeSecondaryCopyKey.METRIC_LINES),
                    ),
                    MiuixMetricItem(
                        value = certificateCount.toString(),
                        label = resolveTeeCopy(TeeSecondaryCopyKey.METRIC_CERTIFICATES),
                    ),
                ),
            )
        }
        item(key = "report-title") {
            MiuixSectionTitle(
                text = resolveTeeCopy(TeeSecondaryCopyKey.SECTION_REPORT),
                topPadding = 8.dp,
            )
        }
        item(key = "report-card") {
            TeeDetailsReportCardMiuix(exportText = exportText)
        }
    }
}

@Composable
private fun TeeDetailsReportCardMiuix(exportText: String) {
    MiuixHeaderContentCard(
        title = if (exportText.isBlank()) {
            resolveTeeCopy(TeeSecondaryCopyKey.NO_EXPORT)
        } else {
            resolveTeeCopy(TeeSecondaryCopyKey.REPORT_BODY)
        },
        summary = if (exportText.isBlank()) {
            resolveTeeCopy(TeeSecondaryCopyKey.NO_EXPORT_SUMMARY_SHORT)
        } else {
            resolveTeeCopy(TeeSecondaryCopyKey.REPORT_BODY_SUMMARY_SELECTABLE)
        },
        content = if (exportText.isBlank()) {
            null
        } else {
            {
                MiuixInsetTextPanel(
                    text = exportText,
                    modifier = Modifier.padding(12.dp),
                    monospace = true,
                )
            }
        },
    )
}
