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

package com.eltavine.duckdetector.features.kernelcheck.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/**
 * Complete localizable copy for one Kernel Check card. Fixed text is a message or plural; raw
 * kernel strings, paths, matched marker text, probe lines, technical identifiers and error
 * messages remain [UiText.Literal].
 */
data class KernelCheckCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<KernelCheckHeaderFactCopy>,
    val identityRows: List<KernelCheckDetailRowCopy>,
    val anomalyRows: List<KernelCheckDetailRowCopy>,
    val behaviorRows: List<KernelCheckDetailRowCopy>,
    val impactItems: List<KernelCheckImpactItemCopy>,
    val methodRows: List<KernelCheckDetailRowCopy>,
    val scanRows: List<KernelCheckDetailRowCopy>,
    val sections: KernelCheckSectionsCopy,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class KernelCheckHeaderFactCopy(
    val fact: KernelCheckHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class KernelCheckDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: List<UiText> = emptyList(),
    val detailMonospace: Boolean = false,
)

data class KernelCheckImpactItemCopy(
    val text: UiText,
    val status: DetectorStatus,
)

data class KernelCheckSectionsCopy(
    val identity: UiText,
    val anomalies: UiText,
    val behavior: UiText,
    val impact: UiText,
    val methods: UiText,
    val scan: UiText,
)
