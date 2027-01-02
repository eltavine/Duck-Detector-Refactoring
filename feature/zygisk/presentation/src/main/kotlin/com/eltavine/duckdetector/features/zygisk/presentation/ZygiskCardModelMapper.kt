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
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadTrigger
import com.eltavine.duckdetector.features.zygisk.domain.toDetectorStatus
import com.eltavine.duckdetector.features.zygisk.presentation.copy.ZygiskCardCopyMapper
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskCardModel
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskDetailRowModel
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskHeaderFact
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskHeaderFactModel

class ZygiskCardModelMapper {

    fun map(
        report: ZygiskReport,
    ): ZygiskCardModel {
        return ZygiskCardModel(
            title = "Zygisk",
            subtitle = buildSubtitle(report),
            status = report.toDetectorStatus(),
            verdict = buildVerdict(report),
            summary = buildSummary(report),
            headerFacts = buildHeaderFacts(report),
            stateRows = buildStateRows(report),
            impactItems = buildImpactItems(report),
            methodRows = buildMethodRows(report),
            signalRows = buildSignalRows(report),
            references = report.references,
            copy = ZygiskCardCopyMapper().map(report),
        )
    }

    private fun buildSubtitle(
        report: ZygiskReport,
    ): String {
        return when (report.stage) {
            ZygiskStage.LOADING -> "system ptrace I/O + cross-process fd trap + linker/maps/heap/runtime"
            ZygiskStage.FAILED -> "zygote injection scan failed"
            ZygiskStage.READY -> "${report.strongHitCount} strong · ${report.effectiveHeuristicHitCount} heuristic · ${report.dangerSignalCount + report.warningSignalCount} signal(s)"
        }
    }

    private fun buildVerdict(
        report: ZygiskReport,
    ): String {
        return when (report.stage) {
            ZygiskStage.LOADING -> "Scanning Zygisk runtime traces"
            ZygiskStage.FAILED -> "Zygisk scan failed"
            ZygiskStage.READY -> when {
                report.fdTrapDetected -> "Cross-process FD trap is positive"
                report.systemPtrace.analysis.detectedCount > 0 -> "System ptrace evidence detected"
                report.nativeStrongHitCount > 0 -> "${report.nativeStrongHitCount} direct runtime signal(s)"
                report.effectiveHeuristicHitCount >= 2 -> "${report.effectiveHeuristicHitCount} heuristic families converged"
                report.effectiveHeuristicHitCount == 1 -> "One heuristic family needs review"
                report.fullyClean -> "No Zygisk runtime signal"
                else -> "Zygisk result needs more support"
            }
        }
    }

    private fun buildSummary(
        report: ZygiskReport,
    ): String {
        return when (report.stage) {
            ZygiskStage.LOADING ->
                "The detector is collecting runtime traces, cross-process specialization evidence, and init and zygote ptrace I/O checks."

            ZygiskStage.FAILED ->
                report.errorMessage ?: "Zygisk detection failed before evidence could be assembled."

            ZygiskStage.READY -> when (report.toDetectorStatus()) {
                DetectorStatus.danger() -> if (report.systemPtrace.analysis.detectedCount > 0) {
                    "Calibrated crash_dump I/O counts indicate ptrace activity on init or this app's zygote. The process rows show which target matched. This signal does not identify an injection or root framework; other findings retain their own meaning."
                } else if (report.strongHitCount > 0) {
                    "FD trap or direct runtime probes exposed evidence consistent with TMP_PATH leakage, specialization tampering, namespace bypass, linker redirection, ptrace attachment, or libc-hook side effects."
                } else {
                    "Multiple heuristic families surfaced in the current process. Review the individual findings and benign causes; these observations do not establish Zygisk injection."
                }

                DetectorStatus.warning() -> if (report.startupIo?.hasEvidence == true) {
                    "Three paired cold starts show unusual writes in both roles. The startup pattern needs review and cannot establish injection or provider identity."
                } else if (report.startupReadDiff.detected) {
                    if (report.startupReadDiff.trigger == ZygiskStartupReadTrigger.ORDINARY_VS_ISOLATED_EARLY) {
                        "Ordinary helper processes executed reproducible pre-AppComponentFactory read I/O absent from paired plain isolated starts on the same device. Review for non-isolated Zygisk specialization IPC or OEM framework startup differences; non-AOSP baseline coverage is limited."
                    } else {
                        "Plain isolated services forked from main zygote executed far more cold-start read syscalls than app_zygote isolated controls on the same device, consistent with Zygisk specialization or unload/cleanup I/O. Non-AOSP OEM baseline coverage is limited, so this result is corroborating evidence only and does not establish injection alone."
                    }
                } else {
                    "Only heuristic residue surfaced, so this result should be read together with Memory and Mount before treating it as a confirmed Zygisk runtime."
                }

                DetectorStatus.allClear() ->
                    "The FD trap stayed clean and the native runtime snapshot did not expose TMP_PATH, linker, maps, heap, thread, or descriptor traces associated with Zygisk-style injection."

                else -> report.coverageDetail()
            }
        }
    }

    private fun buildHeaderFacts(
        report: ZygiskReport,
    ): List<ZygiskHeaderFactModel> {
        return when (report.stage) {
            ZygiskStage.LOADING -> placeholderFacts(
                "Pending",
                DetectorStatus.info(InfoKind.SUPPORT)
            )

            ZygiskStage.FAILED -> placeholderFacts("Error", DetectorStatus.info(InfoKind.ERROR))
            ZygiskStage.READY -> listOf(
                ZygiskHeaderFactModel(
                    fact = ZygiskHeaderFact.STATE,
                    value = stateLabel(report),
                    status = report.toDetectorStatus(),
                ),
                ZygiskHeaderFactModel(
                    fact = ZygiskHeaderFact.CONFIDENCE,
                    value = confidenceLabel(report),
                    status = confidenceStatus(report),
                ),
                ZygiskHeaderFactModel(
                    fact = ZygiskHeaderFact.FD_TRAP,
                    value = when {
                        report.fdTrapDetected -> "Detected"
                        report.fdTrapAvailable -> "Clean"
                        else -> "Unavailable"
                    },
                    status = when {
                        report.fdTrapDetected -> DetectorStatus.danger()
                        report.fdTrapAvailable -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                ZygiskHeaderFactModel(
                    fact = ZygiskHeaderFact.NATIVE,
                    value = when {
                        report.nativeAvailable -> "Ready"
                        else -> "Unavailable"
                    },
                    status = when {
                        report.nativeAvailable -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
            )
        }
    }

    private fun buildStateRows(
        report: ZygiskReport,
    ): List<ZygiskDetailRowModel> {
        return when (report.stage) {
            ZygiskStage.LOADING -> placeholderRows(
                listOf("State", "Confidence", "Strong signals", "Heuristic signals"),
                DetectorStatus.info(InfoKind.SUPPORT),
                "Pending",
            )

            ZygiskStage.FAILED -> placeholderRows(
                listOf("State", "Confidence", "Strong signals", "Heuristic signals"),
                DetectorStatus.info(InfoKind.ERROR),
                "Error",
            )

            ZygiskStage.READY -> listOf(
                ZygiskDetailRowModel(
                    label = "State",
                    value = stateLabel(report),
                    status = report.toDetectorStatus(),
                    detail = "FD trap or a direct runtime strong hit is red. One heuristic family is yellow; multiple families escalate to red. Maps and FD loader-path residue count as one family.",
                ),
                ZygiskDetailRowModel(
                    label = "Confidence",
                    value = confidenceLabel(report),
                    status = confidenceStatus(report),
                    detail = when {
                        report.strongHitCount > 0 -> "Runtime or cross-process evidence is present."
                        report.effectiveHeuristicHitCount > 0 -> "Only weaker corroboration probes fired."
                        report.fullyClean -> "The requested scan paths completed without positive evidence."
                        else -> report.coverageDetail()
                    },
                ),
                ZygiskDetailRowModel(
                    label = "Strong signals",
                    value = report.strongHitCount.toString(),
                    status = if (report.strongHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
                    detail = "Strong signals include calibrated init or zygote ptrace I/O evidence, FD trap, NeoZygisk TMP_PATH leakage, namespace bypass, linker hook, and TracerPid positives.",
                ),
                ZygiskDetailRowModel(
                    label = "Heuristic signals",
                    value = report.effectiveHeuristicHitCount.toString(),
                    status = when {
                        report.effectiveHeuristicHitCount >= 2 -> DetectorStatus.danger()
                        report.effectiveHeuristicHitCount == 1 -> DetectorStatus.warning()
                        report.providerCoverageLimited -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                    detail = "Heuristic probes cover paired startup I/O, solist drift, maps and smaps anomalies, atexit handlers, pthread_key destructors, suspicious threads or fds, and heap entropy.",
                ),
            )
        }
    }

    private fun buildMethodRows(
        report: ZygiskReport,
    ): List<ZygiskDetailRowModel> {
        return when (report.stage) {
            ZygiskStage.LOADING -> placeholderMethodRows(DetectorStatus.info(InfoKind.SUPPORT), "Pending")

            ZygiskStage.FAILED -> placeholderMethodRows(DetectorStatus.info(InfoKind.ERROR), "Error")

            ZygiskStage.READY -> report.methods.map { method ->
                ZygiskDetailRowModel(
                    label = method.label,
                    value = method.summary,
                    status = methodStatus(method),
                    detail = method.detail,
                    detailMonospace = false,
                    icon = method.method.rowIcon(),
                )
            } + systemPtraceRows(report.systemPtrace)
        }
    }

    private fun placeholderMethodRows(
        status: DetectorStatus,
        value: String,
    ): List<ZygiskDetailRowModel> {
        return ZygiskMethod.entries.map { method ->
            ZygiskDetailRowModel(label = method.label, value = value, status = status, icon = method.rowIcon())
        }
    }

    private fun placeholderFacts(
        value: String,
        status: DetectorStatus,
    ): List<ZygiskHeaderFactModel> {
        return listOf(
            ZygiskHeaderFactModel(ZygiskHeaderFact.STATE, value, status),
            ZygiskHeaderFactModel(ZygiskHeaderFact.CONFIDENCE, value, status),
            ZygiskHeaderFactModel(ZygiskHeaderFact.FD_TRAP, value, status),
            ZygiskHeaderFactModel(ZygiskHeaderFact.NATIVE, value, status),
        )
    }

    private fun placeholderRows(
        labels: List<String>,
        status: DetectorStatus,
        value: String,
    ): List<ZygiskDetailRowModel> {
        return labels.map { label ->
            ZygiskDetailRowModel(
                label = label,
                value = value,
                status = status,
            )
        }
    }

    private fun methodStatus(
        method: ZygiskMethodResult,
    ): DetectorStatus {
        return when (method.outcome) {
            ZygiskMethodOutcome.CLEAN -> DetectorStatus.allClear()
            ZygiskMethodOutcome.WARNING -> DetectorStatus.warning()
            ZygiskMethodOutcome.DETECTED -> DetectorStatus.danger()
            ZygiskMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
        }
    }

    private fun stateLabel(
        report: ZygiskReport,
    ): String {
        return when (report.toDetectorStatus()) {
            DetectorStatus.danger() -> "Danger"
            DetectorStatus.warning() -> "Warning"
            DetectorStatus.allClear() -> "Clear"
            else -> "Support"
        }
    }

    private fun confidenceLabel(
        report: ZygiskReport,
    ): String {
        return when {
            report.strongHitCount > 0 -> "High"
            report.effectiveHeuristicHitCount > 0 -> "Medium"
            report.fullyClean -> "High"
            else -> "Partial"
        }
    }

    private fun confidenceStatus(
        report: ZygiskReport,
    ): DetectorStatus {
        return when {
            report.strongHitCount > 0 -> DetectorStatus.danger()
            report.effectiveHeuristicHitCount > 0 -> DetectorStatus.warning()
            report.fullyClean -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        }
    }

}
