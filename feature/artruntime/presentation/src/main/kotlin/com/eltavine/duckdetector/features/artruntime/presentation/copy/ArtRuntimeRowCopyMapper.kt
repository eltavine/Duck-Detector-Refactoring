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

package com.eltavine.duckdetector.features.artruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodDetail
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodOutcome
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodResult
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodSummary
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignal
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignalSemantics
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeUnavailableReason
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeRowIcon

internal class ArtRuntimeRowCopyMapper {
    fun signalRows(report: ArtRuntimeReport): List<ArtRuntimeDetailRowCopy> =
        when (report.stage) {
            ArtRuntimeStage.LOADING -> listOf(
                ArtRuntimeDetailRowCopy(
                    label = text(ArtRuntimeCopyKey.SIGNAL_LOADING_LABEL),
                    value = text(ArtRuntimeCopyKey.VALUE_PENDING),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )
            ArtRuntimeStage.FAILED -> listOf(
                ArtRuntimeDetailRowCopy(
                    label = text(ArtRuntimeCopyKey.SIGNAL_LOADING_LABEL),
                    value = text(ArtRuntimeCopyKey.VALUE_ERROR),
                    status = DetectorStatus.info(InfoKind.ERROR),
                ),
            )
            ArtRuntimeStage.READY -> if (report.signals.isNotEmpty()) {
                report.signals.map(::signalRow)
            } else {
                listOf(
                    ArtRuntimeDetailRowCopy(
                        label = text(ArtRuntimeCopyKey.SIGNAL_READY_LABEL),
                        value = if (report.hasReducedCoverage) {
                            text(ArtRuntimeCopyKey.VALUE_UNAVAILABLE)
                        } else {
                            text(ArtRuntimeCopyKey.VALUE_CLEAN)
                        },
                        status = if (report.hasReducedCoverage) {
                            DetectorStatus.info(InfoKind.SUPPORT)
                        } else {
                            DetectorStatus.allClear()
                        },
                        detail = if (report.hasReducedCoverage) {
                            unavailableSignalDetail(report)
                        } else {
                            text(ArtRuntimeCopyKey.NO_UNEXPECTED_SIGNALS_DETAIL)
                        },
                    ),
                )
            }
        }

    private fun unavailableSignalDetail(report: ArtRuntimeReport): UiText =
        when (report.unavailableKind) {
            ArtRuntimeUnavailableReason.RUNTIME_FILES_UNOBSERVED ->
                text(ArtRuntimeCopyKey.SUMMARY_UNAVAILABLE_RUNTIME_FILES)
            null -> report.unavailableReason?.let(UiText::Literal)
                ?: text(ArtRuntimeCopyKey.NO_UNEXPECTED_SIGNALS_DETAIL)
        }

    private fun signalRow(signal: ArtRuntimeSignal): ArtRuntimeDetailRowCopy {
        val status = when (signal.severity) {
            ArtRuntimeSeverity.DANGER -> DetectorStatus.danger()
            ArtRuntimeSeverity.WARNING -> DetectorStatus.warning()
        }
        val semantics = signal.semantics
        if (semantics == null) {
            return ArtRuntimeDetailRowCopy(
                label = UiText.Literal(signal.label),
                value = UiText.Literal(signal.value),
                status = status,
                detail = UiText.Literal(signal.detail),
                detailMonospace = signal.detailMonospace,
                icon = signal.probe.rowIcon(),
            )
        }
        val (label, value, detail) = when (semantics) {
            is ArtRuntimeSignalSemantics.NativeMethod -> Triple(
                UiText.Literal(semantics.methodName),
                text(ArtRuntimeCopyKey.SIGNAL_METHOD_NATIVE_VALUE),
                text(
                    ArtRuntimeCopyKey.SIGNAL_METHOD_NATIVE_DETAIL,
                    raw(semantics.methodName),
                    raw("0x${semantics.modifiers.toString(16)}"),
                ),
            )
            is ArtRuntimeSignalSemantics.TracerPid -> Triple(
                text(ArtRuntimeCopyKey.SIGNAL_TRACER_LABEL),
                text(ArtRuntimeCopyKey.SIGNAL_TRACER_VALUE, raw(semantics.pid.toString())),
                text(ArtRuntimeCopyKey.SIGNAL_TRACER_DETAIL, raw(semantics.pid.toString())),
            )
            is ArtRuntimeSignalSemantics.Jdwp -> Triple(
                text(ArtRuntimeCopyKey.SIGNAL_JDWP_LABEL),
                if (semantics.connected) {
                    text(ArtRuntimeCopyKey.SIGNAL_JDWP_CONNECTED)
                } else {
                    text(ArtRuntimeCopyKey.VALUE_WAITING)
                },
                text(
                    ArtRuntimeCopyKey.SIGNAL_JDWP_DETAIL,
                    raw(semantics.connected.toString()),
                    raw(semantics.waiting.toString()),
                    raw("FLAG_DEBUGGABLE=${semantics.appDebuggable}"),
                ),
            )
            ArtRuntimeSignalSemantics.SeccompDisabled -> Triple(
                text(ArtRuntimeCopyKey.SIGNAL_SECCOMP_LABEL),
                text(ArtRuntimeCopyKey.SIGNAL_SECCOMP_VALUE),
                text(ArtRuntimeCopyKey.SIGNAL_SECCOMP_DETAIL),
            )
            is ArtRuntimeSignalSemantics.AgentThread -> Triple(
                text(ArtRuntimeCopyKey.SIGNAL_AGENT_LABEL, raw(semantics.comm)),
                plural(
                    ArtRuntimeCopyKey.SIGNAL_AGENT_VALUE,
                    semantics.count,
                    count(semantics.count),
                ),
                text(
                    ArtRuntimeCopyKey.SIGNAL_AGENT_DETAIL,
                    raw(semantics.comm),
                    raw(semantics.tidSummary),
                ),
            )
            ArtRuntimeSignalSemantics.GlibPair -> Triple(
                text(ArtRuntimeCopyKey.SIGNAL_GLIB_LABEL),
                text(ArtRuntimeCopyKey.SIGNAL_GLIB_VALUE, raw(GMAIN), raw(GDBUS)),
                text(ArtRuntimeCopyKey.SIGNAL_GLIB_DETAIL),
            )
        }
        return ArtRuntimeDetailRowCopy(
            label = label,
            value = value,
            status = status,
            detail = detail,
            detailMonospace = signal.detailMonospace,
            icon = signal.probe.rowIcon(),
        )
    }

    fun methodRows(report: ArtRuntimeReport): List<ArtRuntimeDetailRowCopy> =
        when (report.stage) {
            ArtRuntimeStage.LOADING -> ArtRuntimeProbeKind.entries.map { kind ->
                ArtRuntimeDetailRowCopy(
                    label = text(probeKey(kind)),
                    value = text(ArtRuntimeCopyKey.VALUE_PENDING),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                    icon = kind.rowIcon(),
                )
            }
            ArtRuntimeStage.FAILED -> ArtRuntimeProbeKind.entries.map { kind ->
                ArtRuntimeDetailRowCopy(
                    label = text(probeKey(kind)),
                    value = text(ArtRuntimeCopyKey.VALUE_ERROR),
                    status = DetectorStatus.info(InfoKind.ERROR),
                    icon = kind.rowIcon(),
                )
            }
            ArtRuntimeStage.READY -> report.methods.map { method ->
                ArtRuntimeDetailRowCopy(
                    label = text(probeKey(method.probe)),
                    value = method.summaryCopy?.let(::methodSummaryText)
                        ?: UiText.Literal(method.summary),
                    status = methodStatus(method),
                    detail = method.detailCopy?.let { text(methodDetailKey(it)) }
                        ?: UiText.Literal(method.detail),
                    icon = method.probe.rowIcon(),
                )
            }
        }

    private fun probeKey(probe: ArtRuntimeProbeKind): ArtRuntimeCopyKey = when (probe) {
        ArtRuntimeProbeKind.METHOD_MODIFIERS -> ArtRuntimeCopyKey.PROBE_METHOD_MODIFIERS
        ArtRuntimeProbeKind.DEBUGGER_TRACER -> ArtRuntimeCopyKey.PROBE_DEBUGGER_TRACER
        ArtRuntimeProbeKind.TASK_THREADS -> ArtRuntimeCopyKey.PROBE_TASK_THREADS
    }

    private fun methodDetailKey(detail: ArtRuntimeMethodDetail): ArtRuntimeCopyKey = when (detail) {
        ArtRuntimeMethodDetail.MODIFIER_FLAGS -> ArtRuntimeCopyKey.METHOD_DETAIL_MODIFIERS
        ArtRuntimeMethodDetail.DEBUGGER_TRACER -> ArtRuntimeCopyKey.METHOD_DETAIL_DEBUGGER
        ArtRuntimeMethodDetail.TASK_THREADS -> ArtRuntimeCopyKey.METHOD_DETAIL_THREADS
    }

    private fun methodSummaryText(summary: ArtRuntimeMethodSummary): UiText = when (summary) {
        is ArtRuntimeMethodSummary.NativeFlagged -> text(
            ArtRuntimeCopyKey.VALUE_NATIVE_FLAGGED,
            count(summary.count),
        )
        ArtRuntimeMethodSummary.Unavailable -> text(ArtRuntimeCopyKey.VALUE_UNAVAILABLE)
        is ArtRuntimeMethodSummary.CountPartial -> text(
            ArtRuntimeCopyKey.VALUE_AUDITED_PARTIAL,
            count(summary.audited),
            count(summary.expected),
        )
        is ArtRuntimeMethodSummary.CleanWithCount -> text(
            ArtRuntimeCopyKey.VALUE_CLEAN_COUNT,
            count(summary.count),
        )
        ArtRuntimeMethodSummary.Clean -> text(ArtRuntimeCopyKey.VALUE_CLEAN)
        ArtRuntimeMethodSummary.Attached -> text(ArtRuntimeCopyKey.VALUE_ATTACHED)
        ArtRuntimeMethodSummary.Review -> text(ArtRuntimeCopyKey.VALUE_REVIEW)
        ArtRuntimeMethodSummary.TracerPartial -> text(ArtRuntimeCopyKey.VALUE_PARTIAL_STATUS)
        ArtRuntimeMethodSummary.AgentHit -> text(ArtRuntimeCopyKey.VALUE_AGENT_HIT)
        ArtRuntimeMethodSummary.GlibPair -> text(ArtRuntimeCopyKey.VALUE_GLIB_PAIR)
        is ArtRuntimeMethodSummary.ReadPartial -> text(
            ArtRuntimeCopyKey.VALUE_UNREADABLE_TASKS,
            count(summary.read),
            count(summary.unreadable),
        )
    }

    fun scanRows(report: ArtRuntimeReport): List<ArtRuntimeDetailRowCopy> {
        if (report.stage != ArtRuntimeStage.READY) return emptyList()
        return listOf(
            ArtRuntimeDetailRowCopy(
                label = text(ArtRuntimeCopyKey.ROW_SCAN_DEBUGGABLE_LABEL),
                value = if (report.isAppDebuggable) {
                    text(ArtRuntimeCopyKey.VALUE_DEBUGGABLE)
                } else {
                    text(ArtRuntimeCopyKey.VALUE_RELEASE)
                },
                status = if (report.isAppDebuggable) {
                    DetectorStatus.info(InfoKind.SUPPORT)
                } else {
                    DetectorStatus.allClear()
                },
            ),
            ArtRuntimeDetailRowCopy(
                label = text(ArtRuntimeCopyKey.ROW_SCAN_METHODS_LABEL),
                value = text(
                    ArtRuntimeCopyKey.VALUE_METHOD_RATIO,
                    count(report.auditedMethodCount),
                    count(report.expectedMethodCount.coerceAtLeast(report.auditedMethodCount)),
                ),
                status = if (report.methodAuditComplete) {
                    DetectorStatus.allClear()
                } else {
                    DetectorStatus.info(InfoKind.SUPPORT)
                },
                icon = ArtRuntimeRowIcon.METHOD_FLAG,
            ),
            ArtRuntimeDetailRowCopy(
                label = text(ArtRuntimeCopyKey.PROBE_TASK_THREADS),
                value = when {
                    !report.taskListReadable || report.totalTaskCount == 0 ->
                        text(ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
                    report.unreadableTaskCount > 0 -> text(
                        ArtRuntimeCopyKey.VALUE_THREADS_WITH_UNREADABLE,
                        count(report.totalTaskCount),
                        count(report.unreadableTaskCount),
                    )
                    else -> countText(report.totalTaskCount)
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

    private fun methodStatus(method: ArtRuntimeMethodResult): DetectorStatus = when (method.outcome) {
        ArtRuntimeMethodOutcome.CLEAN -> DetectorStatus.allClear()
        ArtRuntimeMethodOutcome.WARNING -> DetectorStatus.warning()
        ArtRuntimeMethodOutcome.DETECTED -> DetectorStatus.danger()
        ArtRuntimeMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
    }

    private fun ArtRuntimeProbeKind.rowIcon(): ArtRuntimeRowIcon = when (this) {
        ArtRuntimeProbeKind.METHOD_MODIFIERS -> ArtRuntimeRowIcon.METHOD_FLAG
        ArtRuntimeProbeKind.DEBUGGER_TRACER -> ArtRuntimeRowIcon.DEBUGGER
        ArtRuntimeProbeKind.TASK_THREADS -> ArtRuntimeRowIcon.THREADS
    }

    private fun text(key: ArtRuntimeCopyKey, vararg args: TextArg): UiText =
        UiText.Message(key, args.toList())

    private fun plural(key: ArtRuntimeCopyKey, amount: Int, vararg args: TextArg): UiText =
        UiText.Plural(key, amount.toLong(), args.toList())

    private fun count(value: Int): TextArg = TextArg.Count(value.toLong())

    private fun countText(value: Int): UiText = text(ArtRuntimeCopyKey.VALUE_COUNT, count(value))

    private fun raw(value: String): TextArg = TextArg.Literal(value)

    private companion object {
        const val GMAIN = "gmain"
        const val GDBUS = "gdbus"
    }
}
