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

package com.eltavine.duckdetector.features.tee.presentation.model

import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText

/** Typed visible label/value of one header cell. */
data class TeeHeaderFactCopy(
    val label: UiText,
    val value: UiText,
)

/** Typed visible label/value of one highlight pill. */
data class TeeHighlightSignalCopy(
    val label: UiText,
    val value: UiText,
)

/** Typed visible label/value of one evidence row; technical values remain literal inside them. */
data class TeeFactRowCopy(
    val label: UiText,
    val value: UiText,
)

/** Typed visible title of an evidence section. */
data class TeeFactGroupCopy(
    val title: UiText,
)

/** Typed visible label and literal certificate count. */
data class TeeCertificateSummaryCopy(
    val label: UiText,
    val count: UiText,
)

/** Typed visible label of one footer action. */
data class TeeFooterActionCopy(
    val label: UiText,
)

/** Typed visible network banner label and summary. */
data class TeeNetworkStateCopy(
    val label: UiText,
    val summary: UiText,
)

/**
 * Typed visible copy of the TEE card. The canonical fields on the surrounding models stay intact
 * for export, tests, and the domain/presentation boundary; the UI renders only through this copy.
 */
data class TeeCardCopy(
    override val title: UiText,
    val subtitle: UiText,
    override val verdict: UiText,
    val summary: UiText,
    override val findingDetail: UiText? = null,
    val rkpBadgeLabel: UiText? = null,
) : DetectorHeadlineCopy {
    override val summaryParagraphs: List<UiText> get() = listOf(summary)
}
