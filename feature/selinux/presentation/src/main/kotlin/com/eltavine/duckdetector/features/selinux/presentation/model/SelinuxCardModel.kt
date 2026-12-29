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

package com.eltavine.duckdetector.features.selinux.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.HasHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.report.DetectorHeadline

data class SelinuxCardModel(
    override val title: String,
    val subtitle: String,
    override val status: DetectorStatus,
    override val verdict: String,
    override val summary: String,
    val headerFacts: List<SelinuxHeaderFactModel>,
    val stateRows: List<SelinuxDetailRowModel>,
    val impactItems: List<SelinuxImpactItemModel>,
    val methodRows: List<SelinuxDetailRowModel>,
    val policyRows: List<SelinuxDetailRowModel>,
    val policyNotes: List<SelinuxImpactItemModel>,
    val auditRows: List<SelinuxDetailRowModel>,
    val auditNotes: List<SelinuxImpactItemModel>,
    val deviceRows: List<SelinuxDetailRowModel>,
    val references: List<String>,
    val copy: SelinuxCardCopy? = null,
) : DetectorHeadline, HasHeadlineCopy {
    override val typedCopy: DetectorHeadlineCopy? get() = copy
}

/** The facts in the card's header, in the order the export lists them. */
enum class SelinuxHeaderFact(val label: String) {
    MODE("Mode"),
    POLICY("Policy"),
    AUDIT("Audit"),
    CONTEXT("Context"),
}

data class SelinuxHeaderFactModel(
    val fact: SelinuxHeaderFact,
    val value: String,
    val status: DetectorStatus,
) {
    val label: String get() = fact.label
}

data class SelinuxDetailRowModel(
    val label: String,
    val value: String,
    val status: DetectorStatus,
    val detail: String? = null,
)

data class SelinuxImpactItemModel(
    val text: String,
    val status: DetectorStatus,
)

/** Typed copy for every visible string of the SELinux card, built before any locale is chosen. */
data class SelinuxCardCopy(
    override val title: UiText,
    val subtitle: List<UiText>,
    override val verdict: UiText,
    val summary: List<UiText>,
    val headerFacts: List<SelinuxHeaderFactCopy>,
    val stateRows: List<SelinuxRowCopy>,
    val impactItems: List<SelinuxImpactCopy>,
    val methodRows: List<SelinuxRowCopy>,
    val policyRows: List<SelinuxRowCopy>,
    val policyNotes: List<SelinuxImpactCopy>,
    val auditRows: List<SelinuxRowCopy>,
    val auditNotes: List<SelinuxImpactCopy>,
    val deviceRows: List<SelinuxRowCopy>,
    val references: List<UiText>,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = summary
}

data class SelinuxHeaderFactCopy(
    val fact: SelinuxHeaderFact,
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
)

data class SelinuxRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: List<UiText> = emptyList(),
)

data class SelinuxImpactCopy(
    val text: UiText,
    val status: DetectorStatus,
)
