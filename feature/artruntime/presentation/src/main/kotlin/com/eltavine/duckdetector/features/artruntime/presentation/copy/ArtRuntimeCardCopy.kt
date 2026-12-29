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

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeThreadCategory
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeHeaderFact
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeMetricKind
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeRowIcon

data class ArtRuntimeHeaderFactCopy(
    val fact: ArtRuntimeHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class ArtRuntimeMetricCopy(
    val kind: ArtRuntimeMetricKind,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class ArtRuntimeDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText? = null,
    val detailMonospace: Boolean = false,
    val icon: ArtRuntimeRowIcon? = null,
)

enum class ArtRuntimeSectionKind(val id: String) {
    TELEMETRY("telemetry"),
    SIGNALS("signals"),
    METHODS("methods"),
    SCAN("scan"),
}

data class ArtRuntimeSectionCopy(
    val kind: ArtRuntimeSectionKind,
    val title: UiText,
    val rows: List<ArtRuntimeDetailRowCopy> = emptyList(),
)

data class ArtRuntimeThreadRowCopy(
    val category: ArtRuntimeThreadCategory,
    val threadName: UiText,
    val summary: UiText,
)

data class ArtRuntimeThreadGroupCopy(
    val category: ArtRuntimeThreadCategory,
    val label: UiText,
    val rows: List<ArtRuntimeThreadRowCopy>,
)

data class ArtRuntimeInspectorCopy(
    val title: UiText,
    val summary: UiText,
    val closeLabel: UiText,
    val overviewTitle: UiText,
    val totalTasksLabel: UiText,
    val totalTasksValue: UiText,
    val daemonsLabel: UiText,
    val daemonsValue: UiText,
    val emptyTitle: UiText,
    val emptySummary: UiText,
    val groups: List<ArtRuntimeThreadGroupCopy>,
)

data class ArtRuntimeCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<ArtRuntimeHeaderFactCopy>,
    val metrics: List<ArtRuntimeMetricCopy>,
    val sections: List<ArtRuntimeSectionCopy>,
    val inspectorAction: UiText,
    val inspector: ArtRuntimeInspectorCopy,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}
