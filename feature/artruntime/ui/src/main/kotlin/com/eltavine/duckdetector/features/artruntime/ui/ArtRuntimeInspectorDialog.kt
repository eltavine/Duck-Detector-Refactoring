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

package com.eltavine.duckdetector.features.artruntime.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeveloperMode
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeThreadRowModel
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveDetailSectionTitle
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveMetricSummaryCard
import io.github.xiaotong6666.uihelper.adaptive.DetailMetric
import io.github.xiaotong6666.uihelper.adaptive.DetailTextRow
import io.github.xiaotong6666.uihelper.adaptive.adaptiveGroupedTextRows
import io.github.xiaotong6666.uihelper.adaptive.adaptiveValue
import io.github.xiaotong6666.uihelper.dialog.AdaptiveDetailsDialog

@Composable
internal fun ArtRuntimeInspectorDialog(
    show: Boolean,
    totalTaskCount: Int,
    artDaemonCount: Int,
    threadRows: List<ArtRuntimeThreadRowModel>,
    onDismiss: () -> Unit,
) {
    val grouped = remember(threadRows) { threadRows.groupBy { it.groupLabel } }
    val maxListHeight = adaptiveValue(material = 500.dp, miuix = 440.dp)
    val overviewTitle = stringResource(R.string.artruntime_inspector_overview)
    val totalTasksLabel = stringResource(R.string.artruntime_inspector_total_threads)
    val daemonsLabel = stringResource(R.string.artruntime_metric_art_daemons)
    val emptyTitle = stringResource(R.string.artruntime_inspector_empty_title)
    val emptySummary = stringResource(R.string.artruntime_inspector_empty_summary)

    AdaptiveDetailsDialog(
        show = show,
        title = stringResource(R.string.artruntime_inspector_title),
        summary = stringResource(R.string.artruntime_inspector_summary),
        icon = Icons.Rounded.DeveloperMode,
        closeLabel = stringResource(R.string.artruntime_inspector_close),
        onDismiss = onDismiss,
        materialTitleStyle = MaterialTheme.typography.titleLarge,
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = maxListHeight),
            verticalArrangement = Arrangement.spacedBy(0.dp),
        ) {
            item(key = "overview-title") {
                AdaptiveDetailSectionTitle(text = overviewTitle, topPadding = 0.dp)
            }
            item(key = "overview-card") {
                AdaptiveMetricSummaryCard(
                    metrics = listOf(
                        DetailMetric(value = totalTaskCount.toString(), label = totalTasksLabel),
                        DetailMetric(value = artDaemonCount.toString(), label = daemonsLabel),
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 12.dp),
                )
            }
            if (grouped.isEmpty()) {
                adaptiveGroupedTextRows(
                    keyPrefix = "empty-threads",
                    rows = listOf(
                        DetailTextRow(
                            title = emptyTitle,
                            summary = emptySummary,
                            key = "empty",
                        ),
                    ),
                    miuixBottomPadding = 8.dp,
                    materialBottomPadding = 10.dp,
                )
            } else {
                grouped.forEach { (groupLabel, rows) ->
                    item(key = "title:$groupLabel") {
                        AdaptiveDetailSectionTitle(text = groupLabel)
                    }
                    adaptiveGroupedTextRows(
                        keyPrefix = "group:$groupLabel",
                        rows = rows.mapIndexed { index, row ->
                            DetailTextRow(
                                title = row.threadName,
                                summary = row.summary,
                                key = "${row.threadName}:$index",
                            )
                        },
                        miuixBottomPadding = 8.dp,
                        materialBottomPadding = 10.dp,
                    )
                }
            }
        }
    }
}
