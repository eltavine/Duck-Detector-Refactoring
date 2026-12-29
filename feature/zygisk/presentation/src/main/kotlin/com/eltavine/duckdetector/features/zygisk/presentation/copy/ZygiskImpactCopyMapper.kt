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
import com.eltavine.duckdetector.features.zygisk.domain.StartupIoState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.toDetectorStatus
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskImpactCopy

internal class ZygiskImpactCopyMapper {
    fun map(report: ZygiskReport): List<ZygiskImpactCopy> = when (report.stage) {
        ZygiskStage.LOADING -> listOf(
            ZygiskImpactCopy(
                text = text(ZygiskCopyKey.IMPACT_LOADING),
                status = DetectorStatus.info(InfoKind.SUPPORT),
            ),
        )

        ZygiskStage.FAILED -> listOf(
            ZygiskImpactCopy(
                text = report.errorMessage?.let { literal(it) } ?: text(ZygiskCopyKey.IMPACT_FAILED),
                status = DetectorStatus.info(InfoKind.ERROR),
            ),
        )

        ZygiskStage.READY -> when (report.toDetectorStatus()) {
            DetectorStatus.danger() -> listOf(
                ZygiskImpactCopy(
                    text = when {
                        report.systemPtrace.analysis.detectedCount > 0 -> text(ZygiskCopyKey.IMPACT_DANGER_PTRACE)
                        report.strongHitCount > 0 -> text(ZygiskCopyKey.IMPACT_DANGER_STRONG)
                        else -> text(ZygiskCopyKey.IMPACT_DANGER_HEURISTIC)
                    },
                    status = DetectorStatus.danger(),
                ),
                ZygiskImpactCopy(
                    text = text(ZygiskCopyKey.IMPACT_DANGER_CAUTION),
                    status = DetectorStatus.warning(),
                ),
            )

            DetectorStatus.warning() -> listOf(
                ZygiskImpactCopy(
                    text = text(ZygiskCopyKey.IMPACT_WARNING_LEAD),
                    status = DetectorStatus.warning(),
                ),
                ZygiskImpactCopy(
                    text = text(ZygiskCopyKey.IMPACT_WARNING_WITH_MEMORY),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )

            DetectorStatus.allClear() -> listOf(
                ZygiskImpactCopy(
                    text = text(ZygiskCopyKey.IMPACT_CLEAN_LEAD),
                    status = DetectorStatus.allClear(),
                ),
                ZygiskImpactCopy(
                    text = text(ZygiskCopyKey.IMPACT_CLEAN_CAUTION),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )

            else -> listOf(
                ZygiskImpactCopy(text = coverage(report), status = DetectorStatus.info(InfoKind.SUPPORT)),
                ZygiskImpactCopy(
                    text = text(ZygiskCopyKey.IMPACT_MORE_SUPPORT_REVIEW),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )
        }
    }
}

internal fun coverage(report: ZygiskReport): UiText = when {
    report.provider.hasEvidence && report.startupIo?.state == StartupIoState.NO_MATCH ->
        text(ZygiskCopyKey.COVERAGE_PROVIDER_STARTUP_CONTROL)

    report.startupIo?.state == StartupIoState.INCONCLUSIVE ->
        text(ZygiskCopyKey.COVERAGE_STARTUP_INCONCLUSIVE)

    report.startupIo?.state == StartupIoState.UNCALIBRATED ->
        text(ZygiskCopyKey.COVERAGE_STARTUP_UNCALIBRATED)

    report.startupIo?.state == StartupIoState.UNAVAILABLE ->
        text(ZygiskCopyKey.COVERAGE_STARTUP_UNAVAILABLE)

    report.provider.hasEvidence -> text(ZygiskCopyKey.COVERAGE_PROVIDER_ALONE)
    report.provider.limited -> text(ZygiskCopyKey.COVERAGE_PROVIDER_LIMITED)
    else -> text(ZygiskCopyKey.COVERAGE_GENERIC)
}
