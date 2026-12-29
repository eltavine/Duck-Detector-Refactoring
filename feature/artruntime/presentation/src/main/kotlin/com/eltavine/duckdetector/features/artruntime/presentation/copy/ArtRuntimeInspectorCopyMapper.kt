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

package com.eltavine.duckdetector.features.artruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeThreadCategory

internal class ArtRuntimeInspectorCopyMapper {
    fun map(report: ArtRuntimeReport): ArtRuntimeInspectorCopy {
        val groups = report.threadEntries.groupBy { it.category }.map { (category, entries) ->
            ArtRuntimeThreadGroupCopy(
                category = category,
                label = text(threadCategoryKey(category)),
                rows = entries.map { entry ->
                    ArtRuntimeThreadRowCopy(
                        category = category,
                        threadName = UiText.Literal(entry.name),
                        summary = UiText.Literal(entry.summary),
                    )
                },
            )
        }
        return ArtRuntimeInspectorCopy(
            title = text(ArtRuntimeCopyKey.INSPECTOR_TITLE),
            summary = text(ArtRuntimeCopyKey.INSPECTOR_SUMMARY),
            closeLabel = text(ArtRuntimeCopyKey.INSPECTOR_CLOSE),
            overviewTitle = text(ArtRuntimeCopyKey.INSPECTOR_OVERVIEW),
            totalTasksLabel = text(ArtRuntimeCopyKey.INSPECTOR_TOTAL_THREADS),
            totalTasksValue = countText(report.totalTaskCount),
            daemonsLabel = text(ArtRuntimeCopyKey.METRIC_ART_DAEMONS),
            daemonsValue = countText(report.artDaemonThreadCount),
            emptyTitle = text(ArtRuntimeCopyKey.INSPECTOR_EMPTY_TITLE),
            emptySummary = text(ArtRuntimeCopyKey.INSPECTOR_EMPTY_SUMMARY),
            groups = groups,
        )
    }

    private fun threadCategoryKey(
        category: ArtRuntimeThreadCategory,
    ): ArtRuntimeCopyKey = when (category) {
        ArtRuntimeThreadCategory.ART_DAEMON ->
            ArtRuntimeCopyKey.THREAD_GROUP_ART_DAEMONS
        ArtRuntimeThreadCategory.INSTRUMENTATION_SUSPECT ->
            ArtRuntimeCopyKey.THREAD_GROUP_INSTRUMENTATION
        ArtRuntimeThreadCategory.APP_AND_NATIVE ->
            ArtRuntimeCopyKey.THREAD_GROUP_APP_NATIVE
    }

    private fun text(key: ArtRuntimeCopyKey, vararg args: TextArg): UiText =
        UiText.Message(key, args.toList())

    private fun count(value: Int): TextArg = TextArg.Count(value.toLong())

    private fun countText(value: Int): UiText = text(ArtRuntimeCopyKey.VALUE_COUNT, count(value))
}
