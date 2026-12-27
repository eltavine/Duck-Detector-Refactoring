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

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeveloperMode
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import com.eltavine.duckdetector.core.ui.components.GroupedDetailMetric
import com.eltavine.duckdetector.core.ui.components.GroupedDetailRow
import com.eltavine.duckdetector.core.ui.components.groupedDetailsContent
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeInspectorCopy
import io.github.xiaotong6666.uihelper.dialog.AdaptiveShellLazyDetailsDialog

@Composable
internal fun ArtRuntimeInspectorDialog(
    show: Boolean,
    copy: ArtRuntimeInspectorCopy,
    onDismiss: () -> Unit,
) {
    val grouped = linkedMapOf<String, List<GroupedDetailRow>>()
    for (group in copy.groups) {
        val label = group.label.resolve()
        val rows = ArrayList<GroupedDetailRow>(group.rows.size)
        for ((index, row) in group.rows.withIndex()) {
            rows += GroupedDetailRow(
                title = row.threadName.resolve(),
                summary = row.summary.resolve(),
                key = "${row.category.name}:$index",
            )
        }
        grouped[label] = rows
    }
    val overviewTitle = copy.overviewTitle.resolve()
    val totalTasks = GroupedDetailMetric(
        value = copy.totalTasksValue.resolve(),
        label = copy.totalTasksLabel.resolve(),
    )
    val daemons = GroupedDetailMetric(
        value = copy.daemonsValue.resolve(),
        label = copy.daemonsLabel.resolve(),
    )
    val emptyRow = GroupedDetailRow(
        title = copy.emptyTitle.resolve(),
        summary = copy.emptySummary.resolve(),
        key = "empty",
    )

    AdaptiveShellLazyDetailsDialog(
        show = show,
        title = copy.title.resolve(),
        summary = copy.summary.resolve(),
        icon = Icons.Rounded.DeveloperMode,
        closeLabel = copy.closeLabel.resolve(),
        onDismiss = onDismiss,
        materialTitleStyle = MaterialTheme.typography.titleLarge,
    ) {
        groupedDetailsContent(
            overviewTitle = overviewTitle,
            metrics = { listOf(totalTasks, daemons) },
            groups = grouped,
            emptyRow = emptyRow,
            emptyKeyPrefix = "empty-threads",
        )
    }
}
