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

package com.eltavine.duckdetector.features.su.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/**
 * Localizable copy for one SU card snapshot. Raw evidence stays in [UiText.Literal] values; every
 * fixed sentence is a message or plural selected by the presentation mappers.
 */
data class SuCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<SuHeaderFactCopy>,
    val artifactRows: List<SuDetailRowCopy>,
    val contextRows: List<SuDetailRowCopy>,
    val impactItems: List<SuImpactCopy>,
    val methodRows: List<SuDetailRowCopy>,
    val scanRows: List<SuDetailRowCopy>,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class SuHeaderFactCopy(
    val fact: SuHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class SuDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText? = null,
    val detailMonospace: Boolean = false,
)

data class SuImpactCopy(
    val text: UiText,
    val status: DetectorStatus,
)
