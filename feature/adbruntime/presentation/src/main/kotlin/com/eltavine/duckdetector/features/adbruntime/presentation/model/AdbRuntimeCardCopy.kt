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

package com.eltavine.duckdetector.features.adbruntime.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/** Stable identity for each compact overview cell; labels and values stay localized copy. */
enum class AdbRuntimeHeaderFact {
    ADB,
    CONTRADICTIONS,
    USB,
    NETWORK,
}

/** Locale-independent card copy for every section rendered by the ADB Runtime card. */
data class AdbRuntimeCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val inconsistenciesSectionTitle: UiText,
    val impactSectionTitle: UiText,
    val detectionMethodsSectionTitle: UiText,
    val scanSummarySectionTitle: UiText,
    val headerFacts: List<AdbRuntimeHeaderFactCopy>,
    val signalRows: List<AdbRuntimeDetailRowCopy>,
    val impactRows: List<AdbRuntimeDetailRowCopy>,
    val methodRows: List<AdbRuntimeDetailRowCopy>,
    val scanRows: List<AdbRuntimeDetailRowCopy>,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class AdbRuntimeHeaderFactCopy(
    val fact: AdbRuntimeHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class AdbRuntimeDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: List<UiText> = emptyList(),
)
