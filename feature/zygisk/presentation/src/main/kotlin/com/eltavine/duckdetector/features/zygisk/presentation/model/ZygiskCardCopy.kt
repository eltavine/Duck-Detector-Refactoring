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

package com.eltavine.duckdetector.features.zygisk.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/** Locale-independent copy for every visible string on the Zygisk detector card. */
data class ZygiskCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val securityStateSectionTitle: UiText,
    val impactSectionTitle: UiText,
    val detectionMethodsSectionTitle: UiText,
    val signalsSectionTitle: UiText,
    val referencesSectionTitle: UiText,
    val headerFacts: List<ZygiskHeaderFactCopy>,
    val stateRows: List<ZygiskDetailRowCopy>,
    val impactItems: List<ZygiskImpactCopy>,
    val methodRows: List<ZygiskDetailRowCopy>,
    val signalRows: List<ZygiskDetailRowCopy>,
    val references: List<UiText>,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class ZygiskHeaderFactCopy(
    val fact: ZygiskHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class ZygiskDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: List<UiText> = emptyList(),
    val detailMonospace: Boolean = false,
    val icon: ZygiskRowIcon? = null,
)

data class ZygiskImpactCopy(
    val text: UiText,
    val status: DetectorStatus,
)
