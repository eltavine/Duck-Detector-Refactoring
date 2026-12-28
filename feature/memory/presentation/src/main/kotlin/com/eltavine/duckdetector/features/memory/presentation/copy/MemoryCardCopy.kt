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

package com.eltavine.duckdetector.features.memory.presentation.copy

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryHeaderFact
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryIntegrityMetricKind
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon

data class MemorySectionsCopy(
    val integrity: UiText,
    val hooks: UiText,
    val mappings: UiText,
    val loader: UiText,
    val impact: UiText,
    val methods: UiText,
    val scan: UiText,
)

data class MemoryHeaderFactCopy(
    val fact: MemoryHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class MemoryRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText? = null,
    val detailMonospace: Boolean = false,
    val icon: MemoryRowIcon? = null,
)

data class MemoryImpactCopy(
    val text: UiText,
    val status: DetectorStatus,
)

data class MemoryMetricCopy(
    val kind: MemoryIntegrityMetricKind,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class MemoryAlertCopy(
    val title: UiText,
    val detail: UiText,
    val status: DetectorStatus,
)

/** Region title and summary carry raw native evidence, so only the group label is localized. */
data class MemoryExecRegionCopy(
    val groupLabel: UiText,
    val title: UiText,
    val summary: UiText,
)

data class MemoryIntegrityOverviewCopy(
    val visible: Boolean,
    val checkedElfCount: UiText,
    val jumpHitCount: UiText,
    val smallAnonSlabCount: UiText,
    val jitCacheCount: UiText,
    val metrics: List<MemoryMetricCopy>,
    val alert: MemoryAlertCopy? = null,
    val regionRows: List<MemoryExecRegionCopy> = emptyList(),
    val findingRows: List<MemoryRowCopy> = emptyList(),
)

data class MemoryInspectorMetricCopy(
    val label: UiText,
    val value: UiText,
)

data class MemoryInspectorCopy(
    val action: UiText,
    val title: UiText,
    val summary: UiText,
    val closeLabel: UiText,
    val overviewTitle: UiText,
    val metrics: List<MemoryInspectorMetricCopy>,
    val emptyTitle: UiText,
    val emptySummary: UiText,
)

data class MemoryCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val sections: MemorySectionsCopy,
    val headerFacts: List<MemoryHeaderFactCopy>,
    val hookRows: List<MemoryRowCopy>,
    val mappingRows: List<MemoryRowCopy>,
    val loaderRows: List<MemoryRowCopy>,
    val impactItems: List<MemoryImpactCopy>,
    val methodRows: List<MemoryRowCopy>,
    val scanRows: List<MemoryRowCopy>,
    val integrity: MemoryIntegrityOverviewCopy,
    val inspector: MemoryInspectorCopy,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}
