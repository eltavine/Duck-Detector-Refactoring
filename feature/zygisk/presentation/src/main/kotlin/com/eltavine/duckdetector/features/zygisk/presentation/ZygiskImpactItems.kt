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

package com.eltavine.duckdetector.features.zygisk.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.zygisk.domain.StartupIoState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.toDetectorStatus
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskImpactItemModel

internal fun buildImpactItems(
    report: ZygiskReport,
): List<ZygiskImpactItemModel> {
    return when (report.stage) {
        ZygiskStage.LOADING -> listOf(
            ZygiskImpactItemModel(
                text = "Collecting the native runtime snapshot, cross-process FD trap, and init and zygote ptrace I/O results.",
                status = DetectorStatus.info(InfoKind.SUPPORT),
            ),
        )

        ZygiskStage.FAILED -> listOf(
            ZygiskImpactItemModel(
                text = report.errorMessage ?: "Zygisk detection failed.",
                status = DetectorStatus.info(InfoKind.ERROR),
            ),
        )

        ZygiskStage.READY -> when (report.toDetectorStatus()) {
            DetectorStatus.danger() -> listOf(
                ZygiskImpactItemModel(
                    text = if (report.systemPtrace.analysis.detectedCount > 0) {
                        "The init or zygote read count matches a traced-thread model. This is system-process ptrace evidence and does not identify an injection framework."
                    } else if (report.strongHitCount > 0) {
                        "This process exposed direct runtime evidence or the cross-process specialization path behaved like a Zygisk-sanitized child process."
                    } else {
                        "Multiple heuristic families need review. Their convergence does not establish Zygisk injection."
                    },
                    status = DetectorStatus.danger(),
                ),
                ZygiskImpactItemModel(
                    text = "Read the individual findings together with Memory and Mount; runtime residue can also have legitimate causes.",
                    status = DetectorStatus.warning(),
                ),
            )

            DetectorStatus.warning() -> listOf(
                ZygiskImpactItemModel(
                    text = "Yellow means only weaker corroboration traces were found, not a single decisive runtime primitive on their own.",
                    status = DetectorStatus.warning(),
                ),
                ZygiskImpactItemModel(
                    text = "Read this together with Memory and Mount, which can still surface loader and mapping residue in parallel.",
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )

            DetectorStatus.allClear() -> listOf(
                ZygiskImpactItemModel(
                    text = "No direct runtime or converging heuristic signal surfaced in the current app process.",
                    status = DetectorStatus.allClear(),
                ),
                ZygiskImpactItemModel(
                    text = "A clean result reduces confidence in active Zygisk-style tampering for this process, but it does not prove the whole device is stock.",
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )

            else -> listOf(
                ZygiskImpactItemModel(
                    text = report.coverageDetail(),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
                ZygiskImpactItemModel(
                    text = "Review the individual methods before interpreting the absence of a runtime signal.",
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )
        }
    }
}

internal fun ZygiskReport.coverageDetail(): String = when {
    provider.hasEvidence && startupIo?.state == StartupIoState.NO_MATCH ->
        "Provider settings were present, but paired startup writes matched the controls."
    startupIo?.state == StartupIoState.INCONCLUSIVE ->
        "The startup samples fit neither the controls nor a supported Zygisk pattern."
    startupIo?.state == StartupIoState.UNCALIBRATED ->
        "The startup counters have no matching build and kernel reference."
    startupIo?.state == StartupIoState.UNAVAILABLE ->
        "The startup comparison could not collect three valid pairs."
    provider.hasEvidence -> "Provider settings alone cannot establish that a provider ran."
    provider.limited -> "The bridge or policy checks did not establish a consistent provider configuration."
    else -> "One or more scan paths were unavailable or inconclusive."
}
