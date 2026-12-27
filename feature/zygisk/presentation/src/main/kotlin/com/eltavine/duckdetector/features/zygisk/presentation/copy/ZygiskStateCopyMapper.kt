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

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.toDetectorStatus
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskDetailRowCopy

internal class ZygiskStateCopyMapper {
    private val headerMapper = ZygiskHeaderCopyMapper()

    fun map(report: ZygiskReport): List<ZygiskDetailRowCopy> = when (report.stage) {
        ZygiskStage.LOADING -> placeholder(text(ZygiskCopyKey.VALUE_PENDING), DetectorStatus.info(InfoKind.SUPPORT))
        ZygiskStage.FAILED -> placeholder(text(ZygiskCopyKey.VALUE_ERROR), DetectorStatus.info(InfoKind.ERROR))
        ZygiskStage.READY -> listOf(
            stateRow(report),
            confidenceRow(report),
            strongSignalsRow(report),
            heuristicSignalsRow(report),
        )
    }

    private fun labels(): List<UiText> = listOf(
        text(ZygiskCopyKey.LABEL_STATE),
        text(ZygiskCopyKey.LABEL_CONFIDENCE),
        text(ZygiskCopyKey.LABEL_STRONG_SIGNALS),
        text(ZygiskCopyKey.LABEL_HEURISTIC_SIGNALS),
    )

    private fun placeholder(value: UiText, status: DetectorStatus): List<ZygiskDetailRowCopy> =
        labels().map { ZygiskDetailRowCopy(label = it, value = value, status = status) }

    private fun stateRow(report: ZygiskReport): ZygiskDetailRowCopy = ZygiskDetailRowCopy(
        label = text(ZygiskCopyKey.LABEL_STATE),
        value = headerMapper.stateLabel(report),
        status = report.toDetectorStatus(),
        detail = listOf(text(ZygiskCopyKey.STATE_DETAIL)),
    )

    private fun confidenceRow(report: ZygiskReport): ZygiskDetailRowCopy = ZygiskDetailRowCopy(
        label = text(ZygiskCopyKey.LABEL_CONFIDENCE),
        value = headerMapper.confidenceLabel(report),
        status = headerMapper.confidenceStatus(report),
        detail = listOf(
            when {
                report.strongHitCount > 0 -> text(ZygiskCopyKey.CONFIDENCE_DETAIL_STRONG)
                report.effectiveHeuristicHitCount > 0 -> text(ZygiskCopyKey.CONFIDENCE_DETAIL_HEURISTIC)
                report.fullyClean -> text(ZygiskCopyKey.CONFIDENCE_DETAIL_CLEAN)
                else -> coverage(report)
            },
        ),
    )

    private fun strongSignalsRow(report: ZygiskReport): ZygiskDetailRowCopy = ZygiskDetailRowCopy(
        label = text(ZygiskCopyKey.LABEL_STRONG_SIGNALS),
        value = literal(report.strongHitCount.toString()),
        status = if (report.strongHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
        detail = listOf(text(ZygiskCopyKey.STRONG_SIGNALS_DETAIL)),
    )

    private fun heuristicSignalsRow(report: ZygiskReport): ZygiskDetailRowCopy = ZygiskDetailRowCopy(
        label = text(ZygiskCopyKey.LABEL_HEURISTIC_SIGNALS),
        value = literal(report.effectiveHeuristicHitCount.toString()),
        status = when {
            report.effectiveHeuristicHitCount >= 2 -> DetectorStatus.danger()
            report.effectiveHeuristicHitCount == 1 -> DetectorStatus.warning()
            report.providerCoverageLimited -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        },
        detail = listOf(text(ZygiskCopyKey.HEURISTIC_SIGNALS_DETAIL)),
    )

}
