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

package com.eltavine.duckdetector.features.memory.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.HasHeadlineCopy
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.report.DetectorHeadline
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCardCopy

data class MemoryCardModel(
    override val title: String,
    val subtitle: String,
    override val status: DetectorStatus,
    override val verdict: String,
    override val summary: String,
    val headerFacts: List<MemoryHeaderFactModel>,
    val hookRows: List<MemoryDetailRowModel>,
    val mappingRows: List<MemoryDetailRowModel>,
    val loaderRows: List<MemoryDetailRowModel>,
    val impactItems: List<MemoryImpactItemModel>,
    val methodRows: List<MemoryDetailRowModel>,
    val scanRows: List<MemoryDetailRowModel>,
    val integrityOverview: MemoryIntegrityOverviewModel,
    val copy: MemoryCardCopy,
) : DetectorHeadline, HasHeadlineCopy {
    override val typedCopy: DetectorHeadlineCopy get() = copy
}

/** The facts in the card's header, in the order the export lists them. */
enum class MemoryHeaderFact(val label: String) {
    CRITICAL("Critical"),
    REVIEW("Review"),
    HOOKS("Hooks"),
    RUNTIME("Runtime"),
}

data class MemoryHeaderFactModel(
    val fact: MemoryHeaderFact,
    val value: String,
    val status: DetectorStatus,
) {
    val label: String get() = fact.label
}

/** A row icon that names what the row is about; rows without one show their status icon. */
enum class MemoryRowIcon {
    VDSO,
    SIGNAL_HANDLER,
    CODE_INTEGRITY,
    TRAMPOLINE_JUMP,
}

data class MemoryDetailRowModel(
    val label: String,
    val value: String,
    val status: DetectorStatus,
    val detail: String? = null,
    val detailMonospace: Boolean = false,
    val icon: MemoryRowIcon? = null,
)

data class MemoryImpactItemModel(
    val text: String,
    val status: DetectorStatus,
)

enum class MemoryIntegrityMetricKind(val label: String) {
    ELF_TEXT_CRC("ELF .text CRC"),
    EXTERNAL_PROCESS_VIEW("External view"),
    ARM64_JUMP_SCAN("ARM64 jump scan"),
    ANON_TRAMPOLINE_SLABS("Anon r-x <256 KiB"),
}

data class MemoryIntegrityMetricModel(
    val kind: MemoryIntegrityMetricKind,
    val value: String,
    val status: DetectorStatus,
) {
    val label: String get() = kind.label
}

data class MemoryIntegrityAlertModel(
    val title: String,
    val detail: String,
    val status: DetectorStatus,
)

data class MemoryExecRegionRowModel(
    val groupLabel: String,
    val title: String,
    val summary: String,
)

data class MemoryIntegrityOverviewModel(
    val visible: Boolean,
    val checkedElfCount: Int,
    val jumpHitCount: Int,
    val smallAnonSlabCount: Int,
    val jitCacheCount: Int,
    val metrics: List<MemoryIntegrityMetricModel>,
    val alert: MemoryIntegrityAlertModel? = null,
    val regionRows: List<MemoryExecRegionRowModel> = emptyList(),
    val findingRows: List<MemoryDetailRowModel> = emptyList(),
)
