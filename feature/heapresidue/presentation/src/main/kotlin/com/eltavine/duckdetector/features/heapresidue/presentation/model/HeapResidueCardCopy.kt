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

package com.eltavine.duckdetector.features.heapresidue.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/**
 * Complete localizable copy for one Zygote heap residue card. Fixed text is a message or plural;
 * raw package names, error messages and probe details stay [UiText.Literal], while the raw
 * argument-name list is passed unmodified as [com.eltavine.duckdetector.core.copy.TextArg.Literal]
 * to the localized sentence.
 */
data class HeapResidueCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<HeapResidueDetailRowCopy>,
    val signalRows: List<HeapResidueDetailRowCopy>,
    val scanRows: List<HeapResidueDetailRowCopy>,
    val impactRows: List<HeapResidueDetailRowCopy>,
    val methodRows: List<HeapResidueDetailRowCopy>,
    val sections: HeapResidueSectionsCopy,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class HeapResidueDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText? = null,
    val canExportHeap: Boolean = false,
)

data class HeapResidueSectionsCopy(
    val signals: UiText,
    val impact: UiText,
    val methods: UiText,
    val scan: UiText,
)
