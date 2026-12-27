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

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.toDetectorStatus
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskHeaderFact
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskHeaderFactCopy

internal class ZygiskHeaderCopyMapper {
    fun map(report: ZygiskReport): List<ZygiskHeaderFactCopy> = when (report.stage) {
        ZygiskStage.LOADING -> placeholder(text(ZygiskCopyKey.VALUE_PENDING), DetectorStatus.info(InfoKind.SUPPORT))
        ZygiskStage.FAILED -> placeholder(text(ZygiskCopyKey.VALUE_ERROR), DetectorStatus.info(InfoKind.ERROR))
        ZygiskStage.READY -> listOf(
            ZygiskHeaderFactCopy(
                fact = ZygiskHeaderFact.STATE,
                label = headerLabel(ZygiskHeaderFact.STATE),
                value = stateLabel(report),
                status = report.toDetectorStatus(),
            ),
            ZygiskHeaderFactCopy(
                fact = ZygiskHeaderFact.CONFIDENCE,
                label = headerLabel(ZygiskHeaderFact.CONFIDENCE),
                value = confidenceLabel(report),
                status = confidenceStatus(report),
            ),
            ZygiskHeaderFactCopy(
                fact = ZygiskHeaderFact.FD_TRAP,
                label = headerLabel(ZygiskHeaderFact.FD_TRAP),
                value = when {
                    report.fdTrapDetected -> text(ZygiskCopyKey.VALUE_DETECTED)
                    report.fdTrapAvailable -> text(ZygiskCopyKey.VALUE_CLEAN)
                    else -> text(ZygiskCopyKey.VALUE_UNAVAILABLE)
                },
                status = when {
                    report.fdTrapDetected -> DetectorStatus.danger()
                    report.fdTrapAvailable -> DetectorStatus.allClear()
                    else -> DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
            ZygiskHeaderFactCopy(
                fact = ZygiskHeaderFact.NATIVE,
                label = headerLabel(ZygiskHeaderFact.NATIVE),
                value = if (report.nativeAvailable) {
                    text(ZygiskCopyKey.VALUE_READY)
                } else {
                    text(ZygiskCopyKey.VALUE_UNAVAILABLE)
                },
                status = if (report.nativeAvailable) {
                    DetectorStatus.allClear()
                } else {
                    DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
        )
    }

    fun headerLabel(fact: ZygiskHeaderFact): UiText = text(
        when (fact) {
            ZygiskHeaderFact.STATE -> ZygiskCopyKey.LABEL_STATE
            ZygiskHeaderFact.CONFIDENCE -> ZygiskCopyKey.LABEL_CONFIDENCE
            ZygiskHeaderFact.FD_TRAP -> ZygiskCopyKey.HEADER_FD_TRAP
            ZygiskHeaderFact.NATIVE -> ZygiskCopyKey.HEADER_NATIVE
        },
    )

    fun stateLabel(report: ZygiskReport): UiText = when (report.toDetectorStatus()) {
        DetectorStatus.danger() -> text(ZygiskCopyKey.VALUE_DANGER)
        DetectorStatus.warning() -> text(ZygiskCopyKey.VALUE_WARNING)
        DetectorStatus.allClear() -> text(ZygiskCopyKey.VALUE_CLEAR)
        else -> text(ZygiskCopyKey.VALUE_SUPPORT)
    }

    fun confidenceLabel(report: ZygiskReport): UiText = when {
        report.strongHitCount > 0 -> text(ZygiskCopyKey.VALUE_HIGH)
        report.effectiveHeuristicHitCount > 0 -> text(ZygiskCopyKey.VALUE_MEDIUM)
        report.fullyClean -> text(ZygiskCopyKey.VALUE_HIGH)
        else -> text(ZygiskCopyKey.VALUE_PARTIAL)
    }

    fun confidenceStatus(report: ZygiskReport): DetectorStatus = when {
        report.strongHitCount > 0 -> DetectorStatus.danger()
        report.effectiveHeuristicHitCount > 0 -> DetectorStatus.warning()
        report.fullyClean -> DetectorStatus.allClear()
        else -> DetectorStatus.info(InfoKind.SUPPORT)
    }

    private fun placeholder(value: UiText, status: DetectorStatus): List<ZygiskHeaderFactCopy> =
        ZygiskHeaderFact.entries.map { fact ->
            ZygiskHeaderFactCopy(fact = fact, label = headerLabel(fact), value = value, status = status)
        }
}
