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
import com.eltavine.duckdetector.core.copy.HasHeadlineCopy
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.report.DetectorHeadline

data class PlayIntegrityFixCardModel(
    override val title: String,
    val subtitle: String,
    override val status: DetectorStatus,
    override val verdict: String,
    override val summary: String,
    val headerFacts: List<PlayIntegrityFixHeaderFactModel>,
    val propertyRows: List<PlayIntegrityFixDetailRowModel>,
    val consistencyRows: List<PlayIntegrityFixDetailRowModel>,
    val nativeRows: List<PlayIntegrityFixDetailRowModel>,
    val impactItems: List<PlayIntegrityFixImpactItemModel>,
    val methodRows: List<PlayIntegrityFixDetailRowModel>,
    val scanRows: List<PlayIntegrityFixDetailRowModel>,
    val copy: PlayIntegrityFixCardCopy,
) : DetectorHeadline, HasHeadlineCopy {
    override val typedCopy: DetectorHeadlineCopy get() = copy
}

/** The facts in the card's header, in the order the export lists them. */
enum class PlayIntegrityFixHeaderFact(val label: String) {
    DIRECT("Direct"),
    REVIEW("Review"),
    PROPS("Props"),
    NATIVE("Native"),
}

data class PlayIntegrityFixHeaderFactModel(
    val fact: PlayIntegrityFixHeaderFact,
    val value: String,
    val status: DetectorStatus,
) {
    val label: String get() = fact.label
}

data class PlayIntegrityFixDetailRowModel(
    val label: String,
    val value: String,
    val status: DetectorStatus,
    val detail: String? = null,
    val detailMonospace: Boolean = false,
)

data class PlayIntegrityFixImpactItemModel(
    val text: String,
    val status: DetectorStatus,
)
