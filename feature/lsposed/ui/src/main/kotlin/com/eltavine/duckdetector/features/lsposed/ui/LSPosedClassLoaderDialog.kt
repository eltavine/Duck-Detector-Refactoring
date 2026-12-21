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

package com.eltavine.duckdetector.features.lsposed.ui

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.res.stringResource
import com.eltavine.duckdetector.core.ui.components.GroupedDetailMetric
import com.eltavine.duckdetector.core.ui.components.GroupedDetailRow
import com.eltavine.duckdetector.core.ui.components.groupedDetailsContent
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderOverviewModel
import io.github.xiaotong6666.uihelper.dialog.AdaptiveShellLazyDetailsDialog

@Composable
internal fun LSPosedClassLoaderDialog(
    show: Boolean,
    overview: LSPosedClassLoaderOverviewModel,
    onDismiss: () -> Unit,
) {
    val groupedLoaders = remember(overview.loaderRows) {
        overview.loaderRows.groupBy { it.groupLabel }
    }
    val overviewTitle = stringResource(R.string.lsposed_census_overview)
    val artCountLabel = stringResource(R.string.lsposed_metric_art_classlinker)
    val jvmCountLabel = stringResource(R.string.lsposed_metric_jvm_reachable)
    val gapCountLabel = stringResource(R.string.lsposed_metric_census_gap)
    val emptyTitle = stringResource(R.string.lsposed_census_empty_title)
    val emptySummary = stringResource(R.string.lsposed_census_empty_summary)

    AdaptiveShellLazyDetailsDialog(
        show = show,
        title = stringResource(R.string.lsposed_census_title),
        summary = stringResource(R.string.lsposed_census_summary),
        icon = Icons.Rounded.Layers,
        closeLabel = stringResource(R.string.lsposed_census_close),
        onDismiss = onDismiss,
        materialTitleStyle = MaterialTheme.typography.titleLarge,
    ) {
        groupedDetailsContent(
            overviewTitle = overviewTitle,
            metrics = {
                listOf(
                    GroupedDetailMetric(value = overview.artRegisteredCount.toString(), label = artCountLabel),
                    GroupedDetailMetric(value = overview.jvmReachableCount.toString(), label = jvmCountLabel),
                    GroupedDetailMetric(value = overview.censusGapCount.toString(), label = gapCountLabel),
                )
            },
            groups = groupedLoaders.mapValues { (_, rows) ->
                rows.mapIndexed { index, row ->
                    GroupedDetailRow(
                        title = row.className,
                        summary = row.summary,
                        key = "${row.className}:$index",
                    )
                }
            },
            emptyRow = GroupedDetailRow(title = emptyTitle, summary = emptySummary, key = "empty"),
            emptyKeyPrefix = "empty-loaders",
        )
    }
}
