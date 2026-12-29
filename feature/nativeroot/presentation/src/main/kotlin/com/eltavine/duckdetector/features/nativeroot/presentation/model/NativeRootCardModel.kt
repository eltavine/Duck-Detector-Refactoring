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

package com.eltavine.duckdetector.features.nativeroot.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.HasHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.report.DetectorHeadline

data class NativeRootCardModel(
    override val title: String,
    val subtitle: String,
    override val status: DetectorStatus,
    override val verdict: String,
    override val summary: String,
    val headerFacts: List<NativeRootHeaderFactModel>,
    val nativeRows: List<NativeRootDetailRowModel>,
    val runtimeRows: List<NativeRootDetailRowModel>,
    val kernelRows: List<NativeRootDetailRowModel>,
    val propertyRows: List<NativeRootDetailRowModel>,
    val impactItems: List<NativeRootImpactItemModel>,
    val methodRows: List<NativeRootDetailRowModel>,
    val scanRows: List<NativeRootDetailRowModel>,
    val copy: NativeRootCardCopy? = null,
) : DetectorHeadline, HasHeadlineCopy {
    override val typedCopy: DetectorHeadlineCopy? get() = copy
}

/** The facts in the card's header, in the order the export lists them. */
enum class NativeRootHeaderFact(val label: String) {
    FLAGS("Flags"),
    DIRECT("Direct"),
    KERNEL("Kernel"),
    RUNTIME("Runtime"),
}

data class NativeRootHeaderFactModel(
    val fact: NativeRootHeaderFact,
    val value: String,
    val status: DetectorStatus,
    val copy: NativeRootHeaderFactCopy? = null,
) {
    val label: String get() = fact.label
}

data class NativeRootHeaderFactCopy(
    val label: UiText,
    val value: UiText,
)

data class NativeRootDetailRowModel(
    val label: String,
    val value: String,
    val status: DetectorStatus,
    val detail: String? = null,
    val hiddenCopyText: String? = null,
    val detailMonospace: Boolean = false,
    val copy: NativeRootDetailRowCopy? = null,
)

data class NativeRootImpactItemModel(
    val text: String,
    val status: DetectorStatus,
    val copyText: UiText? = null,
)

data class NativeRootDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val detail: UiText? = null,
    val hiddenCopyText: UiText? = null,
)

data class NativeRootCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}
