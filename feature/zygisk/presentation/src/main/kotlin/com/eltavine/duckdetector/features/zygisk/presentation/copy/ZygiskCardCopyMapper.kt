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
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReferenceKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.toDetectorStatus
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskCardCopy

internal class ZygiskCardCopyMapper {
    fun map(report: ZygiskReport): ZygiskCardCopy = ZygiskCardCopy(
        title = text(ZygiskCopyKey.TITLE),
        subtitle = subtitle(report),
        verdict = verdict(report),
        summary = summary(report),
        securityStateSectionTitle = text(ZygiskCopyKey.SECTION_SECURITY_STATE),
        impactSectionTitle = text(ZygiskCopyKey.SECTION_IMPACT),
        detectionMethodsSectionTitle = text(ZygiskCopyKey.SECTION_DETECTION_METHODS),
        signalsSectionTitle = text(ZygiskCopyKey.SECTION_SIGNALS),
        referencesSectionTitle = text(ZygiskCopyKey.SECTION_REFERENCES),
        headerFacts = ZygiskHeaderCopyMapper().map(report),
        stateRows = ZygiskStateCopyMapper().map(report),
        impactItems = ZygiskImpactCopyMapper().map(report),
        methodRows = ZygiskMethodCopyMapper().map(report),
        signalRows = ZygiskSignalCopyMapper().map(report),
        references = report.references.mapIndexed { index, raw ->
            val kind = report.referenceKinds.getOrNull(index)
            if (kind == null) literal(raw) else reference(kind)
        },
    )

    private fun subtitle(report: ZygiskReport): com.eltavine.duckdetector.core.copy.UiText = when (report.stage) {
        ZygiskStage.LOADING -> text(ZygiskCopyKey.SUBTITLE_LOADING)
        ZygiskStage.FAILED -> text(ZygiskCopyKey.SUBTITLE_FAILED)
        ZygiskStage.READY -> {
            val signals = report.dangerSignalCount + report.warningSignalCount
            plural(
                ZygiskCopyKey.SUBTITLE_READY,
                count = signals,
                count(report.strongHitCount),
                count(report.effectiveHeuristicHitCount),
                count(signals),
            )
        }
    }

    private fun verdict(report: ZygiskReport): com.eltavine.duckdetector.core.copy.UiText = when (report.stage) {
        ZygiskStage.LOADING -> text(ZygiskCopyKey.VERDICT_LOADING)
        ZygiskStage.FAILED -> text(ZygiskCopyKey.VERDICT_FAILED)
        ZygiskStage.READY -> when {
                report.fdTrapDetected -> text(ZygiskCopyKey.VERDICT_FD_POSITIVE)
                report.systemPtrace.analysis.detectedCount > 0 -> text(ZygiskCopyKey.VERDICT_PTRACE_DETECTED)
                report.nativeStrongHitCount > 0 -> plural(
                    ZygiskCopyKey.VERDICT_NATIVE_DIRECT,
                    report.nativeStrongHitCount,
                    count(report.nativeStrongHitCount),
                )
                report.effectiveHeuristicHitCount >= 2 -> plural(
                    ZygiskCopyKey.VERDICT_HEURISTIC_CONVERGED,
                    report.effectiveHeuristicHitCount,
                    count(report.effectiveHeuristicHitCount),
                )
                report.effectiveHeuristicHitCount == 1 -> text(ZygiskCopyKey.VERDICT_HEURISTIC_ONE)
                report.fullyClean -> text(ZygiskCopyKey.VERDICT_CLEAN)
                else -> text(ZygiskCopyKey.VERDICT_MORE_SUPPORT)
            }
    }

    private fun summary(report: ZygiskReport): com.eltavine.duckdetector.core.copy.UiText = when (report.stage) {
        ZygiskStage.LOADING -> text(ZygiskCopyKey.SUMMARY_LOADING)
        ZygiskStage.FAILED -> report.errorMessage?.let { literal(it) }
            ?: text(ZygiskCopyKey.SUMMARY_FAILED)

        ZygiskStage.READY -> when (report.toDetectorStatus()) {
            DetectorStatus.danger() -> when {
                report.systemPtrace.analysis.detectedCount > 0 -> text(ZygiskCopyKey.SUMMARY_DANGER_PTRACE)
                report.strongHitCount > 0 -> text(ZygiskCopyKey.SUMMARY_DANGER_STRONG)
                else -> text(ZygiskCopyKey.SUMMARY_DANGER_HEURISTIC)
            }

            DetectorStatus.warning() -> if (report.startupIo?.hasEvidence == true) {
                text(ZygiskCopyKey.SUMMARY_WARNING_STARTUP)
            } else {
                text(ZygiskCopyKey.SUMMARY_WARNING_HEURISTIC)
            }

            DetectorStatus.allClear() -> text(ZygiskCopyKey.SUMMARY_CLEAN)
            else -> coverage(report)
        }
    }

    private fun reference(kind: ZygiskReferenceKind): com.eltavine.duckdetector.core.copy.UiText = when (kind) {
        ZygiskReferenceKind.FD_TRAP -> text(ZygiskCopyKey.REFERENCES_FD_TRAP)
        ZygiskReferenceKind.SYSTEM_PTRACE_IO -> text(ZygiskCopyKey.REFERENCES_SYSTEM_PTRACE_IO)
        ZygiskReferenceKind.NATIVE_CORRELATION -> text(ZygiskCopyKey.REFERENCES_NATIVE_CORRELATION)
        ZygiskReferenceKind.CROSS_CARD -> text(ZygiskCopyKey.REFERENCES_CROSS_CARD)
    }
}
