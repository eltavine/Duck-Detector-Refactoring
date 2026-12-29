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

package com.eltavine.duckdetector.features.systemproperties.presentation.copy

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/** Localizable copy for the System Properties detector card. */
data class SystemPropertiesCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<SystemPropertiesFactCopy>,
    val coreRows: List<SystemPropertiesRowCopy>,
    val bootRows: List<SystemPropertiesRowCopy>,
    val buildRows: List<SystemPropertiesRowCopy>,
    val sourceRows: List<SystemPropertiesRowCopy>,
    val consistencyRows: List<SystemPropertiesRowCopy>,
    val infoRows: List<SystemPropertiesRowCopy>,
    val impactItems: List<SystemPropertiesImpactCopy>,
    val methodRows: List<SystemPropertiesRowCopy>,
    val scanRows: List<SystemPropertiesRowCopy>,
    val sections: SystemPropertiesSectionCopy,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class SystemPropertiesSectionCopy(
    val securityRuntime: UiText,
    val verifiedBoot: UiText,
    val buildProfile: UiText,
    val sourceConsistency: UiText,
    val crossCheckRules: UiText,
    val deviceInfo: UiText,
    val impact: UiText,
    val detectionMethods: UiText,
    val scanSummary: UiText,
)

data class SystemPropertiesFactCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class SystemPropertiesRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText? = null,
    val detailMonospace: Boolean = false,
)

data class SystemPropertiesImpactCopy(
    val text: UiText,
    val status: DetectorStatus,
)
