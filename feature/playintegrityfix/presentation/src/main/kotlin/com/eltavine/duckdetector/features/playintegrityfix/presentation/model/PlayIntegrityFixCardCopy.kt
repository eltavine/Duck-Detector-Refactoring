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

package com.eltavine.duckdetector.features.playintegrityfix.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/** Locale-independent card copy for every section rendered by the Play Integrity Fix card. */
data class PlayIntegrityFixCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val spoofPropertiesSectionTitle: UiText,
    val consistencySectionTitle: UiText,
    val runtimeTracesSectionTitle: UiText,
    val impactSectionTitle: UiText,
    val methodSectionTitle: UiText,
    val scanSummarySectionTitle: UiText,
    val headerFacts: List<PlayIntegrityFixHeaderFactCopy>,
    val propertyRows: List<PlayIntegrityFixDetailRowCopy>,
    val consistencyRows: List<PlayIntegrityFixDetailRowCopy>,
    val nativeRows: List<PlayIntegrityFixDetailRowCopy>,
    val impactItems: List<PlayIntegrityFixImpactCopy>,
    val methodRows: List<PlayIntegrityFixDetailRowCopy>,
    val scanRows: List<PlayIntegrityFixDetailRowCopy>,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class PlayIntegrityFixHeaderFactCopy(
    val fact: PlayIntegrityFixHeaderFact,
    val label: UiText,
    val value: UiText,
)

data class PlayIntegrityFixDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: List<UiText> = emptyList(),
    val detailMonospace: Boolean = false,
)

data class PlayIntegrityFixImpactCopy(
    val text: UiText,
    val status: DetectorStatus,
)
