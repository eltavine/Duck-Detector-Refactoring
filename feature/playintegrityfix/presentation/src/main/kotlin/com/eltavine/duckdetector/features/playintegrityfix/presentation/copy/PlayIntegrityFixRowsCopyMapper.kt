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

package com.eltavine.duckdetector.features.playintegrityfix.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignal
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixStage
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixDetailRowCopy

internal object PlayIntegrityFixRowsCopyMapper {

    fun propertyRows(report: PlayIntegrityFixReport): List<PlayIntegrityFixDetailRowCopy> {
        return when (report.stage) {
            PlayIntegrityFixStage.LOADING -> placeholderCopyRows(
                labels = propertyPlaceholderLabels(),
                value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_PENDING),
                status = DetectorStatus.info(InfoKind.SUPPORT),
            )

            PlayIntegrityFixStage.FAILED -> placeholderCopyRows(
                labels = propertyPlaceholderLabels(),
                value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR),
                status = DetectorStatus.info(InfoKind.ERROR),
            )

            PlayIntegrityFixStage.READY -> report.propertySignals
                .sortedWith(compareBy<PlayIntegrityFixSignal> { it.category.ordinal }.thenBy { it.label })
                .map(PlayIntegrityFixSignalCopyMapper::copy)
        }
    }

    fun consistencyRows(report: PlayIntegrityFixReport): List<PlayIntegrityFixDetailRowCopy> {
        val labels = listOf(UiText.Message(PlayIntegrityFixCopyKey.ROW_CONSISTENCY_ALIGNMENT))
        return when (report.stage) {
            PlayIntegrityFixStage.LOADING -> placeholderCopyRows(
                labels = labels,
                value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_PENDING),
                status = DetectorStatus.info(InfoKind.SUPPORT),
                monospace = true,
            )

            PlayIntegrityFixStage.FAILED -> placeholderCopyRows(
                labels = labels,
                value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR),
                status = DetectorStatus.info(InfoKind.ERROR),
                monospace = true,
            )

            PlayIntegrityFixStage.READY -> report.consistencySignals
                .sortedBy { it.label }
                .map(PlayIntegrityFixSignalCopyMapper::copy)
        }
    }

    fun nativeRows(report: PlayIntegrityFixReport): List<PlayIntegrityFixDetailRowCopy> {
        return when (report.stage) {
            PlayIntegrityFixStage.LOADING -> placeholderCopyRows(
                labels = nativePlaceholderLabels(),
                value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_PENDING),
                status = DetectorStatus.info(InfoKind.SUPPORT),
                monospace = true,
            )

            PlayIntegrityFixStage.FAILED -> placeholderCopyRows(
                labels = nativePlaceholderLabels(),
                value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR),
                status = DetectorStatus.info(InfoKind.ERROR),
                monospace = true,
            )

            PlayIntegrityFixStage.READY -> if (report.nativeSignals.isEmpty() && !report.nativeAvailable) {
                placeholderCopyRows(
                    labels = nativePlaceholderLabels(),
                    value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                    monospace = true,
                )
            } else {
                report.nativeSignals
                    .sortedBy { it.label }
                    .map(PlayIntegrityFixSignalCopyMapper::copy)
            }
        }
    }

    private fun propertyPlaceholderLabels(): List<UiText> {
        return listOf(
            UiText.Message(PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_CONTROL),
            UiText.Message(PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_PIXEL),
            UiText.Message(PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_DEVICE),
            UiText.Message(PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_SECURITY),
        )
    }

    private fun nativePlaceholderLabels(): List<UiText> {
        return listOf(
            UiText.Message(PlayIntegrityFixCopyKey.ROW_NATIVE_MAPS_TRACE),
            UiText.Message(PlayIntegrityFixCopyKey.ROW_NATIVE_LIBC_RESIDUE),
        )
    }
}
