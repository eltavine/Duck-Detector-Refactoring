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
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixStage
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixDetailRowCopy

internal object PlayIntegrityFixScanCopyMapper {

    fun map(report: PlayIntegrityFixReport): List<PlayIntegrityFixDetailRowCopy> {
        return when (report.stage) {
            PlayIntegrityFixStage.LOADING -> placeholderCopyRows(
                labels = placeholderLabels(),
                value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_PENDING),
                status = DetectorStatus.info(InfoKind.SUPPORT),
            )

            PlayIntegrityFixStage.FAILED -> placeholderCopyRows(
                labels = placeholderLabels(),
                value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR),
                status = DetectorStatus.info(InfoKind.ERROR),
            )

            PlayIntegrityFixStage.READY -> listOf(
                countRow(
                    PlayIntegrityFixCopyKey.ROW_PROPERTIES_CHECKED,
                    report.checkedPropertyCount,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
                countRow(
                    PlayIntegrityFixCopyKey.ROW_PROPERTY_HITS,
                    report.directPropertyCount,
                    propertyCopyStatus(report),
                ),
                countRow(
                    PlayIntegrityFixCopyKey.ROW_REFLECTION_HITS,
                    report.reflectionHitCount,
                    if (report.reflectionHitCount > 0) {
                        DetectorStatus.allClear()
                    } else {
                        DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                countRow(
                    PlayIntegrityFixCopyKey.ROW_GETPROP_HITS,
                    report.getpropHitCount,
                    if (report.getpropHitCount > 0) {
                        DetectorStatus.allClear()
                    } else {
                        DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                countRow(
                    PlayIntegrityFixCopyKey.ROW_JVM_HITS,
                    report.jvmHitCount,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
                countRow(
                    PlayIntegrityFixCopyKey.ROW_NATIVE_PROP_HITS,
                    report.nativePropertyHitCount,
                    when {
                        report.nativePropertyHitCount > 0 -> DetectorStatus.warning()
                        report.nativeAvailable -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                countRow(
                    PlayIntegrityFixCopyKey.ROW_NATIVE_TRACES,
                    report.nativeTraceCount,
                    when {
                        report.nativeSignals.any { it.severity == PlayIntegrityFixSignalSeverity.DANGER } ->
                            DetectorStatus.danger()

                        report.nativeTraceCount > 0 -> DetectorStatus.warning()
                        report.nativeAvailable -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                PlayIntegrityFixDetailRowCopy(
                    label = UiText.Message(PlayIntegrityFixCopyKey.ROW_NATIVE_LIBRARY),
                    value = if (report.nativeAvailable) {
                        UiText.Message(PlayIntegrityFixCopyKey.VALUE_LOADED)
                    } else {
                        UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE)
                    },
                    status = if (report.nativeAvailable) {
                        DetectorStatus.allClear()
                    } else {
                        DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
            )
        }
    }

    private fun countRow(
        key: PlayIntegrityFixCopyKey,
        count: Int,
        status: DetectorStatus,
    ): PlayIntegrityFixDetailRowCopy {
        return PlayIntegrityFixDetailRowCopy(
            label = UiText.Message(key),
            value = UiText.Literal(count.toString()),
            status = status,
        )
    }

    private fun placeholderLabels(): List<UiText> {
        return listOf(
            UiText.Message(PlayIntegrityFixCopyKey.ROW_PROPERTIES_CHECKED),
            UiText.Message(PlayIntegrityFixCopyKey.ROW_PROPERTY_HITS),
            UiText.Message(PlayIntegrityFixCopyKey.ROW_REFLECTION_HITS),
            UiText.Message(PlayIntegrityFixCopyKey.ROW_GETPROP_HITS),
            UiText.Message(PlayIntegrityFixCopyKey.ROW_JVM_HITS),
            UiText.Message(PlayIntegrityFixCopyKey.ROW_NATIVE_PROP_HITS),
            UiText.Message(PlayIntegrityFixCopyKey.ROW_NATIVE_TRACES),
            UiText.Message(PlayIntegrityFixCopyKey.ROW_NATIVE_LIBRARY),
        )
    }
}
