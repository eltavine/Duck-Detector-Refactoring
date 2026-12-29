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

package com.eltavine.duckdetector.features.networkrisk.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey

/** Locale-independent card copy for every element rendered by the Network Risk card. */
data class NetworkRiskCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<NetworkRiskHeaderFactCopy>,
    val sections: List<NetworkRiskSectionCopy>,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

/** The header facts in the order the card renders them. */
enum class NetworkRiskHeaderFact {
    VPN_TRANSPORT,
    HTTP_PROXY,
    CLIENT_PACKAGES,
    ACTIVE_TESTS,
}

/** The canonical section identifiers, independent of display ordering. */
enum class NetworkRiskSectionKind(
    val key: String,
    val titleKey: NetworkRiskCopyKey,
) {
    NETWORKS("networks", NetworkRiskCopyKey.SECTION_NETWORKS),
    PROXY("proxy", NetworkRiskCopyKey.SECTION_PROXY),
    CLIENTS("clients", NetworkRiskCopyKey.SECTION_CLIENTS),
    MODULES("modules", NetworkRiskCopyKey.SECTION_MODULES),
    SCAN("scan", NetworkRiskCopyKey.SECTION_SCAN),
}

data class NetworkRiskHeaderFactCopy(
    val fact: NetworkRiskHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText,
)

data class NetworkRiskSectionCopy(
    val kind: NetworkRiskSectionKind,
    val title: UiText,
    val rows: List<NetworkRiskDetailRowCopy>,
)

data class NetworkRiskDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText,
)
