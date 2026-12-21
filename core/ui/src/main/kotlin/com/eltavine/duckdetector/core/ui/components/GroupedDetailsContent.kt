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

package com.eltavine.duckdetector.core.ui.components

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveDetailSectionTitle
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveMetricSummaryCard
import io.github.xiaotong6666.uihelper.adaptive.DetailMetric
import io.github.xiaotong6666.uihelper.adaptive.DetailTextRow
import io.github.xiaotong6666.uihelper.adaptive.adaptiveGroupedTextRows

public data class GroupedDetailMetric(val value: String, val label: String)

public data class GroupedDetailRow(val title: String, val summary: String?, val key: String)

/** Renders pre-grouped detail rows in the caller's order, without owning the dialog or its state. */
public fun LazyListScope.groupedDetailsContent(
    overviewTitle: String,
    metrics: () -> List<GroupedDetailMetric>,
    groups: Map<String, List<GroupedDetailRow>>,
    emptyRow: GroupedDetailRow? = null,
    emptyKeyPrefix: String = "empty",
): Unit {
    item(key = "overview-title") {
        AdaptiveDetailSectionTitle(text = overviewTitle, topPadding = 0.dp)
    }
    item(key = "overview-card") {
        AdaptiveMetricSummaryCard(
            metrics = metrics().map { DetailMetric(value = it.value, label = it.label) },
            modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp),
        )
    }
    if (groups.isEmpty() && emptyRow != null) {
        detailRows(emptyKeyPrefix, listOf(emptyRow))
    }
    groups.forEach { (title, rows) ->
        item(key = "title:$title") {
            AdaptiveDetailSectionTitle(text = title)
        }
        detailRows("group:$title", rows)
    }
}

private fun LazyListScope.detailRows(keyPrefix: String, rows: List<GroupedDetailRow>) {
    adaptiveGroupedTextRows(
        keyPrefix = keyPrefix,
        rows = rows.map { DetailTextRow(title = it.title, summary = it.summary, key = it.key) },
        miuixBottomPadding = 8.dp,
        materialBottomPadding = 10.dp,
    )
}
