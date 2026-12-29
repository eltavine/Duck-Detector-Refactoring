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

package com.eltavine.duckdetector.features.customrom.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.HasHeadlineCopy
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.report.DetectorHeadline
import com.eltavine.duckdetector.features.customrom.presentation.copy.CustomRomCardCopy

data class CustomRomCardModel(
    override val title: String,
    val subtitle: String,
    override val status: DetectorStatus,
    override val verdict: String,
    override val summary: String,
    val headerFacts: List<CustomRomHeaderFactModel>,
    val buildRows: List<CustomRomDetailRowModel>,
    val runtimeRows: List<CustomRomDetailRowModel>,
    val frameworkRows: List<CustomRomDetailRowModel>,
    val impactItems: List<CustomRomImpactItemModel>,
    val methodRows: List<CustomRomDetailRowModel>,
    val scanRows: List<CustomRomDetailRowModel>,
    /** Typed localized presentation of this card; canonical English fields above stay for export. */
    val cardCopy: CustomRomCardCopy,
) : DetectorHeadline, HasHeadlineCopy {
    override val typedCopy: DetectorHeadlineCopy get() = cardCopy
}

/** The facts in the card's header, in the order the export lists them. */
enum class CustomRomHeaderFact(val label: String) {
    ROMS("ROMs"),
    BUILD("Build"),
    RUNTIME("Runtime"),
    NATIVE("Native"),
}

data class CustomRomHeaderFactModel(
    val fact: CustomRomHeaderFact,
    val value: String,
    val status: DetectorStatus,
) {
    val label: String get() = fact.label
}

data class CustomRomDetailRowModel(
    val label: String,
    val value: String,
    val status: DetectorStatus,
    val detail: String? = null,
    val detailMonospace: Boolean = false,
)

data class CustomRomImpactItemModel(
    val text: String,
    val status: DetectorStatus,
)
