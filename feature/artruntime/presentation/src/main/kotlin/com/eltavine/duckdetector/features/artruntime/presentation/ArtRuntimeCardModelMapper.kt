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

package com.eltavine.duckdetector.features.artruntime.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodOutcome
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodResult
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import com.eltavine.duckdetector.features.artruntime.domain.toDetectorStatus
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeCardCopyMapper
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeCardModel
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeDetailRowModel
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeHeaderFact
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeHeaderFactModel
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeMetricKind
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeMetricModel
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeRowIcon
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeThreadRowModel

class ArtRuntimeCardModelMapper {

    private val copyMapper = ArtRuntimeCardCopyMapper()

    fun map(report: ArtRuntimeReport): ArtRuntimeCardModel = ArtRuntimeCardModel(
        title = TITLE,
        subtitle = buildSubtitle(report),
        status = report.toDetectorStatus(),
        verdict = buildVerdict(report),
        summary = buildSummary(report),
        headerFacts = buildHeaderFacts(report),
        metrics = buildMetrics(report),
        signalRows = buildSignalRows(report),
        methodRows = buildMethodRows(report),
        scanRows = buildScanRows(report),
        threadRows = report.threadEntries.map { entry ->
            ArtRuntimeThreadRowModel(
                groupLabel = entry.category.label,
                threadName = entry.name,
                summary = entry.summary,
            )
        },
        inspectorVisible = report.stage == ArtRuntimeStage.READY && report.probed,
        totalTaskCount = report.totalTaskCount,
        artDaemonCount = report.artDaemonThreadCount,
        copy = copyMapper.map(report),
    )

    private fun buildSubtitle(report: ArtRuntimeReport): String = when (report.stage) {
        ArtRuntimeStage.LOADING -> "ArtMethod flags + JDWP/TracerPid + /proc/self/task"
        ArtRuntimeStage.FAILED -> "ART runtime probe failed"
        ArtRuntimeStage.READY -> "${report.auditedMethodCount} methods · ${report.totalTaskCount} threads · current VM"
    }

    private fun buildVerdict(report: ArtRuntimeReport): String = when (report.stage) {
        ArtRuntimeStage.LOADING -> "Scanning ART runtime"
        ArtRuntimeStage.FAILED -> "ART runtime scan failed"
        ArtRuntimeStage.READY -> when {
            report.dangerCount > 0 -> "${report.dangerCount} high-risk ART runtime signal(s)"
            report.warningCount > 0 -> "ART runtime state needs review"
            report.hasReducedCoverage -> "Not evaluated"
            else -> "No ART method-flag or debugger signals"
        }
    }

    private fun buildSummary(report: ArtRuntimeReport): String = when (report.stage) {
        ArtRuntimeStage.LOADING ->
            "Auditing pure-Java framework method modifiers, VM debugger state, TracerPid, and process worker threads."
        ArtRuntimeStage.FAILED ->
            report.errorMessage ?: "ART runtime detection failed before evidence was collected."
        ArtRuntimeStage.READY -> when {
            report.dangerCount > 0 ->
                "High-risk signals indicate pure-Java framework kAccNative mutation, live ptrace/JDWP attachment, or an active instrumentation worker thread."
            report.warningCount > 0 ->
                "No high-confidence ArtMethod flag hook surfaced, but developer JDWP, Seccomp state, or GLib loop threads warrant review."
            report.hasReducedCoverage ->
                report.unavailableReason ?: "One or more ART runtime observations were unavailable, so absence is not complete."
            else ->
                "Audited framework lifecycle methods stayed non-native, TracerPid was 0, no JDWP session was attached, and no agent loop threads surfaced."
        }
    }

    private fun buildHeaderFacts(report: ArtRuntimeReport): List<ArtRuntimeHeaderFactModel> {
        return when (report.stage) {
            ArtRuntimeStage.LOADING -> placeholderFacts("Pending", DetectorStatus.info(InfoKind.SUPPORT))
            ArtRuntimeStage.FAILED -> placeholderFacts("Error", DetectorStatus.info(InfoKind.ERROR))
            ArtRuntimeStage.READY -> listOf(
                ArtRuntimeHeaderFactModel(
                    fact = ArtRuntimeHeaderFact.METHODS,
                    value = when {
                        report.nativeFlaggedMethodCount > 0 -> "${report.nativeFlaggedMethodCount} hooked"
                        report.auditedMethodCount == 0 -> "N/A"
                        !report.methodAuditComplete ->
                            "${report.auditedMethodCount}/${report.expectedMethodCount}"
                        else -> "Clean"
                    },
                    status = when {
                        report.nativeFlaggedMethodCount > 0 -> DetectorStatus.danger()
                        !report.methodAuditComplete -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
                ArtRuntimeHeaderFactModel(
                    fact = ArtRuntimeHeaderFact.DEBUGGER,
                    value = when {
                        report.debuggerConnected -> "Attached"
                        report.waitingForDebugger -> "Waiting"
                        else -> "Off"
                    },
                    status = when {
                        (report.debuggerConnected || report.waitingForDebugger) && !report.isAppDebuggable ->
                            DetectorStatus.danger()
                        report.debuggerConnected || report.waitingForDebugger -> DetectorStatus.warning()
                        else -> DetectorStatus.allClear()
                    },
                ),
                ArtRuntimeHeaderFactModel(
                    fact = ArtRuntimeHeaderFact.TRACER,
                    value = when {
                        !report.tracerAuditComplete -> "N/A"
                        report.tracerPid > 0 -> report.tracerPid.toString()
                        else -> "0"
                    },
                    status = when {
                        !report.tracerAuditComplete -> DetectorStatus.info(InfoKind.SUPPORT)
                        report.tracerPid > 0 -> DetectorStatus.danger()
                        else -> DetectorStatus.allClear()
                    },
                ),
                ArtRuntimeHeaderFactModel(
                    fact = ArtRuntimeHeaderFact.THREADS,
                    value = when {
                        !report.taskListReadable || report.totalTaskCount == 0 -> "N/A"
                        report.signals.any { it.probe == ArtRuntimeProbeKind.TASK_THREADS } ->
                            report.totalTaskCount.toString()
                        !report.taskAuditComplete -> "${report.totalTaskCount} partial"
                        else -> report.totalTaskCount.toString()
                    },
                    status = when {
                        report.signals.any {
                            it.probe == ArtRuntimeProbeKind.TASK_THREADS &&
                                it.severity == ArtRuntimeSeverity.DANGER
                        } -> DetectorStatus.danger()
                        report.signals.any { it.probe == ArtRuntimeProbeKind.TASK_THREADS } ->
                            DetectorStatus.warning()
                        !report.taskAuditComplete -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
            )
        }
    }

    private fun buildMetrics(report: ArtRuntimeReport): List<ArtRuntimeMetricModel> {
        if (report.stage != ArtRuntimeStage.READY) return emptyList()
        val denom = report.expectedMethodCount.coerceAtLeast(report.auditedMethodCount)
        return listOf(
            ArtRuntimeMetricModel(
                kind = ArtRuntimeMetricKind.AUDITED_METHODS,
                value = "${report.auditedMethodCount - report.nativeFlaggedMethodCount}/$denom",
                status = when {
                    report.nativeFlaggedMethodCount > 0 -> DetectorStatus.danger()
                    !report.methodAuditComplete -> DetectorStatus.info(InfoKind.SUPPORT)
                    else -> DetectorStatus.allClear()
                },
            ),
            ArtRuntimeMetricModel(
                kind = ArtRuntimeMetricKind.SECCOMP_MODE,
                value = when (report.seccompMode) {
                    2 -> "BPF (2)"
                    1 -> "Strict (1)"
                    0 -> "Off (0)"
                    else -> "N/A"
                },
                status = when (report.seccompMode) {
                    2, 1 -> DetectorStatus.allClear()
                    0 -> DetectorStatus.warning()
                    else -> DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
            ArtRuntimeMetricModel(
                kind = ArtRuntimeMetricKind.ART_DAEMONS,
                value = if (report.taskListReadable && report.totalTaskCount > 0) {
                    report.artDaemonThreadCount.toString()
                } else {
                    "N/A"
                },
                status = if (report.taskAuditComplete) {
                    DetectorStatus.allClear()
                } else {
                    DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
        )
    }

    private fun buildSignalRows(report: ArtRuntimeReport): List<ArtRuntimeDetailRowModel> {
        return when (report.stage) {
            ArtRuntimeStage.LOADING -> listOf(
                ArtRuntimeDetailRowModel("ART signals", "Pending", DetectorStatus.info(InfoKind.SUPPORT)),
            )
            ArtRuntimeStage.FAILED -> listOf(
                ArtRuntimeDetailRowModel("ART signals", "Error", DetectorStatus.info(InfoKind.ERROR)),
            )
            ArtRuntimeStage.READY -> {
                if (report.signals.isNotEmpty()) {
                    report.signals.map { signal ->
                        ArtRuntimeDetailRowModel(
                            label = signal.label,
                            value = signal.value,
                            status = when (signal.severity) {
                                ArtRuntimeSeverity.DANGER -> DetectorStatus.danger()
                                ArtRuntimeSeverity.WARNING -> DetectorStatus.warning()
                            },
                            detail = signal.detail,
                            detailMonospace = signal.detailMonospace,
                            icon = signal.probe.rowIcon(),
                        )
                    }
                } else {
                    listOf(
                        ArtRuntimeDetailRowModel(
                            label = "ART runtime signals",
                            value = if (report.hasReducedCoverage) "Unavailable" else "Clean",
                            status = if (report.hasReducedCoverage) {
                                DetectorStatus.info(InfoKind.SUPPORT)
                            } else {
                                DetectorStatus.allClear()
                            },
                            detail = report.unavailableReason
                                ?: "No unexpected Modifier.NATIVE flags, active debuggers, or agent loop threads were observed.",
                        ),
                    )
                }
            }
        }
    }

    private fun buildMethodRows(report: ArtRuntimeReport): List<ArtRuntimeDetailRowModel> {
        return when (report.stage) {
            ArtRuntimeStage.LOADING -> ArtRuntimeProbeKind.entries.map { kind ->
                ArtRuntimeDetailRowModel(kind.label, "Pending", DetectorStatus.info(InfoKind.SUPPORT), icon = kind.rowIcon())
            }
            ArtRuntimeStage.FAILED -> ArtRuntimeProbeKind.entries.map { kind ->
                ArtRuntimeDetailRowModel(kind.label, "Error", DetectorStatus.info(InfoKind.ERROR), icon = kind.rowIcon())
            }
            ArtRuntimeStage.READY -> report.methods.map { method ->
                ArtRuntimeDetailRowModel(
                    label = method.label,
                    value = method.summary,
                    status = methodStatus(method),
                    detail = method.detail,
                    icon = method.probe.rowIcon(),
                )
            }
        }
    }

    private fun buildScanRows(report: ArtRuntimeReport): List<ArtRuntimeDetailRowModel> {
        if (report.stage != ArtRuntimeStage.READY) return emptyList()
        return listOf(
            ArtRuntimeDetailRowModel(
                label = "Build debuggable flag",
                value = if (report.isAppDebuggable) "Debuggable" else "Release",
                status = if (report.isAppDebuggable) {
                    DetectorStatus.info(InfoKind.SUPPORT)
                } else {
                    DetectorStatus.allClear()
                },
            ),
            ArtRuntimeDetailRowModel(
                label = "Audited Java methods",
                value = "${report.auditedMethodCount}/${report.expectedMethodCount.coerceAtLeast(report.auditedMethodCount)}",
                status = if (report.methodAuditComplete) {
                    DetectorStatus.allClear()
                } else {
                    DetectorStatus.info(InfoKind.SUPPORT)
                },
                icon = ArtRuntimeRowIcon.METHOD_FLAG,
            ),
            ArtRuntimeDetailRowModel(
                label = "Process task threads",
                value = when {
                    !report.taskListReadable || report.totalTaskCount == 0 -> "N/A"
                    report.unreadableTaskCount > 0 ->
                        "${report.totalTaskCount} (${report.unreadableTaskCount} unreadable)"
                    else -> report.totalTaskCount.toString()
                },
                status = if (report.taskAuditComplete) {
                    DetectorStatus.allClear()
                } else {
                    DetectorStatus.info(InfoKind.SUPPORT)
                },
                icon = ArtRuntimeRowIcon.THREADS,
            ),
        )
    }

    private fun placeholderFacts(value: String, status: DetectorStatus): List<ArtRuntimeHeaderFactModel> =
        ArtRuntimeHeaderFact.entries.map { fact -> ArtRuntimeHeaderFactModel(fact, value, status) }

    private fun ArtRuntimeProbeKind.rowIcon(): ArtRuntimeRowIcon = when (this) {
        ArtRuntimeProbeKind.METHOD_MODIFIERS -> ArtRuntimeRowIcon.METHOD_FLAG
        ArtRuntimeProbeKind.DEBUGGER_TRACER -> ArtRuntimeRowIcon.DEBUGGER
        ArtRuntimeProbeKind.TASK_THREADS -> ArtRuntimeRowIcon.THREADS
    }

    private fun methodStatus(method: ArtRuntimeMethodResult): DetectorStatus = when (method.outcome) {
        ArtRuntimeMethodOutcome.CLEAN -> DetectorStatus.allClear()
        ArtRuntimeMethodOutcome.WARNING -> DetectorStatus.warning()
        ArtRuntimeMethodOutcome.DETECTED -> DetectorStatus.danger()
        ArtRuntimeMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
    }

    private companion object {
        const val TITLE = "ART Runtime"
    }
}
