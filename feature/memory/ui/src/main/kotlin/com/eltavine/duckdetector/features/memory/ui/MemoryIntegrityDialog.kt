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
import androidx.compose.runtime.remember
import androidx.compose.ui.res.stringResource
import com.eltavine.duckdetector.core.ui.components.GroupedDetailMetric
import com.eltavine.duckdetector.core.ui.components.GroupedDetailRow
import com.eltavine.duckdetector.core.ui.components.groupedDetailsContent
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityOverviewModel
import io.github.xiaotong6666.uihelper.dialog.AdaptiveShellLazyDetailsDialog

@Composable
internal fun MemoryIntegrityDialog(
    show: Boolean,
    overview: MemoryIntegrityOverviewModel,
    onDismiss: () -> Unit,
) {
    val groupedRegions = remember(overview.regionRows) {
        overview.regionRows.groupBy { it.groupLabel }
    }
    val overviewTitle = stringResource(R.string.memory_inspector_overview)
    val elfCountLabel = stringResource(R.string.memory_inspector_checked_elfs)
    val jumpHitsLabel = stringResource(R.string.memory_inspector_jump_hits)
    val anonSlabsLabel = stringResource(R.string.memory_inspector_anon_slabs)
    val jitRegionsLabel = stringResource(R.string.memory_inspector_jit_caches)
    val emptyTitle = stringResource(R.string.memory_inspector_empty_title)
    val emptySummary = stringResource(R.string.memory_inspector_empty_summary)

    AdaptiveShellLazyDetailsDialog(
        show = show,
        title = stringResource(R.string.memory_inspector_title),
        summary = stringResource(R.string.memory_inspector_summary),
        icon = Icons.Rounded.VerifiedUser,
        closeLabel = stringResource(R.string.memory_inspector_close),
        onDismiss = onDismiss,
        materialTitleStyle = MaterialTheme.typography.titleLarge,
    ) {
        groupedDetailsContent(
            overviewTitle = overviewTitle,
            metrics = {
                listOf(
                    GroupedDetailMetric(value = overview.checkedElfCount.toString(), label = elfCountLabel),
                    GroupedDetailMetric(value = overview.jumpHitCount.toString(), label = jumpHitsLabel),
                    GroupedDetailMetric(value = overview.smallAnonSlabCount.toString(), label = anonSlabsLabel),
                    GroupedDetailMetric(value = overview.jitCacheCount.toString(), label = jitRegionsLabel),
                )
            },
            groups = groupedRegions.mapValues { (_, rows) ->
                rows.mapIndexed { index, row ->
                    GroupedDetailRow(
                        title = row.title,
                        summary = row.summary,
                        key = "${row.title}:$index",
                    )
                }
            },
            emptyRow = GroupedDetailRow(title = emptyTitle, summary = emptySummary, key = "empty"),
            emptyKeyPrefix = "empty-regions",
        )
    }
}
