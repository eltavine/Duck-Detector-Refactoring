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
import com.eltavine.duckdetector.core.ui.copy.resolve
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
    val copy = overview.copy ?: return
    val dialog = copy.dialog
    val groupedLoaders: Map<String, List<GroupedDetailRow>> = buildMap<String, MutableList<GroupedDetailRow>> {
        overview.loaderRows.forEachIndexed { index, row ->
            val rowCopy = copy.loaderRows.getOrNull(index) ?: return@forEachIndexed
            val group = rowCopy.groupLabel.resolve()
            getOrPut(group) { mutableListOf() }.add(
                GroupedDetailRow(
                    title = row.className,
                    summary = rowCopy.summary.resolve(),
                    key = "${row.className}:$index",
                ),
            )
        }
    }
    val overviewTitle = dialog.overview.resolve()
    val metricItems = copy.metrics.map { metric ->
        GroupedDetailMetric(
            value = metric.value.resolve(),
            label = metric.label.resolve(),
        )
    }
    val emptyRow = GroupedDetailRow(
        title = dialog.emptyTitle.resolve(),
        summary = dialog.emptySummary.resolve(),
        key = "empty",
    )

    AdaptiveShellLazyDetailsDialog(
        show = show,
        title = dialog.title.resolve(),
        summary = dialog.summary.resolve(),
        icon = Icons.Rounded.Layers,
        closeLabel = dialog.close.resolve(),
        onDismiss = onDismiss,
        materialTitleStyle = MaterialTheme.typography.titleLarge,
    ) {
        groupedDetailsContent(
            overviewTitle = overviewTitle,
            metrics = { metricItems },
            groups = groupedLoaders,
            emptyRow = emptyRow,
            emptyKeyPrefix = "empty-loaders",
        )
    }
}
