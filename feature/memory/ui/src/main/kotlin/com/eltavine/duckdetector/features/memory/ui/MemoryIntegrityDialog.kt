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

package com.eltavine.duckdetector.features.memory.ui

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import com.eltavine.duckdetector.core.ui.components.GroupedDetailMetric
import com.eltavine.duckdetector.core.ui.components.GroupedDetailRow
import com.eltavine.duckdetector.core.ui.components.groupedDetailsContent
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryInspectorCopy
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryIntegrityOverviewCopy
import io.github.xiaotong6666.uihelper.dialog.AdaptiveShellLazyDetailsDialog

@Composable
internal fun MemoryIntegrityDialog(
    show: Boolean,
    overview: MemoryIntegrityOverviewCopy,
    inspector: MemoryInspectorCopy,
    onDismiss: () -> Unit,
) {
    val groupedRegions = linkedMapOf<String, List<GroupedDetailRow>>()
    for ((groupLabel, rows) in overview.regionRows.groupBy { it.groupLabel }) {
        groupedRegions[groupLabel.resolve()] = rows.mapIndexed { index, row ->
            GroupedDetailRow(
                title = row.title.resolve(),
                summary = row.summary.resolve(),
                key = "${row.title}:$index",
            )
        }
    }
    val metrics = inspector.metrics.map { metric ->
        GroupedDetailMetric(
            value = metric.value.resolve(),
            label = metric.label.resolve(),
        )
    }
    val emptyRow = GroupedDetailRow(
        title = inspector.emptyTitle.resolve(),
        summary = inspector.emptySummary.resolve(),
        key = "empty",
    )
    val overviewTitle = inspector.overviewTitle.resolve()

    AdaptiveShellLazyDetailsDialog(
        show = show,
        title = inspector.title.resolve(),
        summary = inspector.summary.resolve(),
        icon = Icons.Rounded.VerifiedUser,
        closeLabel = inspector.closeLabel.resolve(),
        onDismiss = onDismiss,
        materialTitleStyle = MaterialTheme.typography.titleLarge,
    ) {
        groupedDetailsContent(
            overviewTitle = overviewTitle,
            metrics = { metrics },
            groups = groupedRegions,
            emptyRow = emptyRow,
            emptyKeyPrefix = "empty-regions",
        )
    }
}
