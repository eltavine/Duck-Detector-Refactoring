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

package com.eltavine.duckdetector.features.rootmanagers.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus

/**
 * Complete localizable copy for one Root Managers card. Fixed wording is a typed message;
 * packages, labels, errors and hidden diagnostics remain literal evidence.
 */
data class RootManagersCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    val entryRows: List<RootManagersDetailRowCopy>,
    val profileRows: List<RootManagersDetailRowCopy>,
    val scanRows: List<RootManagersDetailRowCopy>,
    val headerFacts: List<RootManagersDetailRowCopy>,
    val impactRows: List<RootManagersDetailRowCopy>,
    val methodRows: List<RootManagersDetailRowCopy>,
    val sections: RootManagersSectionsCopy,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}

data class RootManagersDetailRowCopy(
    val label: UiText,
    val value: UiText,
    val status: DetectorStatus,
    val detail: UiText? = null,
    val detailMonospace: Boolean = false,
    /** Raw technical node detail copied on a double tap; never translated or shown inline. */
    val hiddenCopyText: String? = null,
)

data class RootManagersSectionsCopy(
    val matches: UiText,
    val profiles: UiText,
    val impact: UiText,
    val methods: UiText,
    val scan: UiText,
)
