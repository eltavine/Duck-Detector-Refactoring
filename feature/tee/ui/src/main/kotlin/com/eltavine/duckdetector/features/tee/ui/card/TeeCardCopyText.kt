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

package com.eltavine.duckdetector.features.tee.ui.card

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCardCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.TeeUiCopyKey
import com.eltavine.duckdetector.features.tee.presentation.model.TeeCardCopy
import com.eltavine.duckdetector.features.tee.presentation.model.TeeCardModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeCertificateSummaryModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeFactGroupModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeFactRowModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeFooterActionModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeHeaderFactModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeHighlightSignalModel
import com.eltavine.duckdetector.features.tee.presentation.model.TeeNetworkStateModel

/**
 * Legacy model fixtures built without typed copy still render their canonical fields verbatim.
 * Production models carry typed copy, so no legacy English lookup is ever consulted here.
 */
internal fun TeeCardModel.visibleCopy(): TeeCardCopy = copy ?: TeeCardCopy(
    title = UiText.Literal(title),
    subtitle = UiText.Literal(subtitle),
    verdict = UiText.Literal(verdict),
    summary = UiText.Literal(summary),
    findingDetail = findingDetail?.let(UiText::Literal),
    rkpBadgeLabel = rkpBadgeLabel?.let(UiText::Literal),
)

internal fun TeeHeaderFactModel.visibleLabel(): UiText = copy?.label ?: UiText.Literal(fact.label)

internal fun TeeHeaderFactModel.visibleValue(): UiText = copy?.value ?: UiText.Literal(value)

internal fun TeeHighlightSignalModel.visibleLabel(): UiText = copy?.label ?: UiText.Literal(label)

internal fun TeeHighlightSignalModel.visibleValue(): UiText = copy?.value ?: UiText.Literal(value)

internal fun TeeFactRowModel.visibleLabel(): UiText = copy?.label ?: UiText.Literal(label)

internal fun TeeFactRowModel.visibleValue(): UiText = copy?.value ?: UiText.Literal(value)

internal fun TeeFactGroupModel.visibleTitle(): UiText = copy?.title ?: UiText.Literal(title)

internal fun TeeCertificateSummaryModel.visibleLabel(): UiText =
    copy?.label ?: UiText.Literal(label)

internal fun TeeCertificateSummaryModel.visibleCount(): UiText =
    copy?.count ?: UiText.Literal(count)

internal fun TeeFooterActionModel.visibleLabel(): UiText {
    copy?.label?.let { return it }
    val canonical = UiText.Literal(label)
    val count = counter ?: return canonical
    // Fixtures without typed copy still route the counter wrapper through the typed catalog.
    return UiText.Message(
        TeeUiCopyKey(TeeCardCopyKey.ACTION_WITH_COUNTER),
        listOf(TextArg.Nested(canonical), TextArg.Literal(count)),
    )
}

internal fun TeeNetworkStateModel.visibleLabel(): UiText = copy?.label ?: UiText.Literal(label)

internal fun TeeNetworkStateModel.visibleSummary(): UiText = copy?.summary ?: UiText.Literal(summary)
