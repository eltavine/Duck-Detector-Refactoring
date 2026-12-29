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

package com.eltavine.duckdetector.features.customrom.presentation.copy

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/** Localized presentation of the Custom ROM card. */
data class CustomRomCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<CustomRomFactCopy>,
    val buildRows: List<CustomRomRowCopy>,
    val runtimeRows: List<CustomRomRowCopy>,
    val frameworkRows: List<CustomRomRowCopy>,
    val impactItems: List<CustomRomImpactCopy>,
    val methodRows: List<CustomRomRowCopy>,
    val scanRows: List<CustomRomRowCopy>,
    val sections: CustomRomSectionsCopy,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

/** One header fact: its localized label, typed value, and detector status. */
data class CustomRomFactCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

/**
 * One key/value row. [detail] holds logical lines joined with newlines at render time; raw
 * evidence inside any of these texts stays a [UiText.Literal].
 */
data class CustomRomRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: List<UiText>? = null,
    val detailMonospace: Boolean = false,
)

/** One impact and guidance bullet. */
data class CustomRomImpactCopy(
    val text: UiText,
    val status: DetectorStatus,
)

/** Section headings for the card's expandable groups. */
data class CustomRomSectionsCopy(
    val buildSignals: UiText,
    val runtimeSignals: UiText,
    val frameworkTraces: UiText,
    val impact: UiText,
    val methods: UiText,
    val scanSummary: UiText,
)
