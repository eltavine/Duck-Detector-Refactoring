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
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeFailureKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeUnavailableReason
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeHeaderFact
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeMetricKind

class ArtRuntimeCardCopyMapper {
    private val rows = ArtRuntimeRowCopyMapper()
    private val inspectorCopy = ArtRuntimeInspectorCopyMapper()


    fun map(report: ArtRuntimeReport): ArtRuntimeCardCopy = ArtRuntimeCardCopy(
        title = text(ArtRuntimeCopyKey.TITLE),
        subtitle = buildSubtitle(report),
        verdict = buildVerdict(report),
        summary = buildSummary(report),
        headerFacts = buildHeaderFacts(report),
        metrics = buildMetrics(report),
        sections = buildSections(report),
        inspectorAction = text(ArtRuntimeCopyKey.INSPECTOR_ACTION, count(report.threadEntries.size)),
        inspector = inspectorCopy.map(report),
    )

    private fun buildSubtitle(report: ArtRuntimeReport): UiText = when (report.stage) {
        ArtRuntimeStage.LOADING -> text(ArtRuntimeCopyKey.SUBTITLE_LOADING)
        ArtRuntimeStage.FAILED -> text(ArtRuntimeCopyKey.SUBTITLE_FAILED)
        ArtRuntimeStage.READY -> text(
            ArtRuntimeCopyKey.SUBTITLE_READY,
            count(report.auditedMethodCount),
            count(report.totalTaskCount),
        )
    }

    private fun buildVerdict(report: ArtRuntimeReport): UiText = when (report.stage) {
        ArtRuntimeStage.LOADING -> text(ArtRuntimeCopyKey.VERDICT_LOADING)
        ArtRuntimeStage.FAILED -> text(ArtRuntimeCopyKey.VERDICT_FAILED)
        ArtRuntimeStage.READY -> when {
            report.dangerCount > 0 -> plural(
                ArtRuntimeCopyKey.VERDICT_DANGER,
                report.dangerCount,
                count(report.dangerCount),
            )
            report.warningCount > 0 -> text(ArtRuntimeCopyKey.VERDICT_REVIEW)
            report.hasReducedCoverage -> text(ArtRuntimeCopyKey.VERDICT_NOT_EVALUATED)
            else -> text(ArtRuntimeCopyKey.VERDICT_CLEAN)
        }
    }

    private fun buildSummary(report: ArtRuntimeReport): UiText = when (report.stage) {
        ArtRuntimeStage.LOADING -> text(ArtRuntimeCopyKey.SUMMARY_LOADING)
        ArtRuntimeStage.FAILED -> failedSummary(report)
        ArtRuntimeStage.READY -> when {
            report.dangerCount > 0 -> text(ArtRuntimeCopyKey.SUMMARY_DANGER)
            report.warningCount > 0 -> text(ArtRuntimeCopyKey.SUMMARY_WARNING)
            report.hasReducedCoverage -> unavailableSummary(report)
            else -> text(ArtRuntimeCopyKey.SUMMARY_CLEAN)
        }
    }

    private fun failedSummary(report: ArtRuntimeReport): UiText = when (report.failureKind) {
        // A probe exception is a known cause; only its technical detail stays verbatim.
        ArtRuntimeFailureKind.PROBE_FAILED -> report.errorMessage
            ?.takeIf { it.isNotBlank() }
            ?.let { text(ArtRuntimeCopyKey.SUMMARY_FAILED_PROBE, raw(it)) }
            ?: text(ArtRuntimeCopyKey.SUMMARY_FAILED_FALLBACK)
        // Unclassified diagnostics have no typed cause and are preserved verbatim.
        ArtRuntimeFailureKind.MESSAGE -> report.errorMessage?.let(UiText::Literal)
            ?: text(ArtRuntimeCopyKey.SUMMARY_FAILED_FALLBACK)
    }

    private fun unavailableSummary(report: ArtRuntimeReport): UiText =
        when (report.unavailableKind) {
            ArtRuntimeUnavailableReason.RUNTIME_FILES_UNOBSERVED ->
                text(ArtRuntimeCopyKey.SUMMARY_UNAVAILABLE_RUNTIME_FILES)
            // Legacy/unknown diagnostics have no typed cause and stay verbatim.
            null -> report.unavailableReason?.let(UiText::Literal)
                ?: text(ArtRuntimeCopyKey.SUMMARY_UNAVAILABLE_FALLBACK)
        }

    private fun buildHeaderFacts(report: ArtRuntimeReport): List<ArtRuntimeHeaderFactCopy> =
        when (report.stage) {
            ArtRuntimeStage.LOADING -> placeholderFacts(
                text(ArtRuntimeCopyKey.VALUE_PENDING),
                DetectorStatus.info(InfoKind.SUPPORT),
            )
            ArtRuntimeStage.FAILED -> placeholderFacts(
                text(ArtRuntimeCopyKey.VALUE_ERROR),
                DetectorStatus.info(InfoKind.ERROR),
            )
            ArtRuntimeStage.READY -> listOf(
                headerFact(
                    fact = ArtRuntimeHeaderFact.METHODS,
                    value = when {
                        report.nativeFlaggedMethodCount > 0 -> text(
                            ArtRuntimeCopyKey.VALUE_HOOKED,
                            count(report.nativeFlaggedMethodCount),
                        )
                        report.auditedMethodCount == 0 ->
                            text(ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
                        !report.methodAuditComplete -> text(
                            ArtRuntimeCopyKey.VALUE_METHOD_RATIO,
                            count(report.auditedMethodCount),
                            count(report.expectedMethodCount),
                        )
                        else -> text(ArtRuntimeCopyKey.VALUE_CLEAN)
                    },
                    status = when {
                        report.nativeFlaggedMethodCount > 0 -> DetectorStatus.danger()
                        !report.methodAuditComplete -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
                headerFact(
                    fact = ArtRuntimeHeaderFact.DEBUGGER,
                    value = when {
                        report.debuggerConnected -> text(ArtRuntimeCopyKey.VALUE_ATTACHED)
                        report.waitingForDebugger -> text(ArtRuntimeCopyKey.VALUE_WAITING)
                        else -> text(ArtRuntimeCopyKey.VALUE_OFF)
                    },
                    status = when {
                        (report.debuggerConnected || report.waitingForDebugger) &&
                            !report.isAppDebuggable -> DetectorStatus.danger()
                        report.debuggerConnected || report.waitingForDebugger ->
                            DetectorStatus.warning()
                        else -> DetectorStatus.allClear()
                    },
                ),
                headerFact(
                    fact = ArtRuntimeHeaderFact.TRACER,
                    value = when {
                        !report.tracerAuditComplete ->
                            text(ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
                        report.tracerPid > 0 -> UiText.Literal(report.tracerPid.toString())
                        else -> UiText.Literal("0")
                    },
                    status = when {
                        !report.tracerAuditComplete -> DetectorStatus.info(InfoKind.SUPPORT)
                        report.tracerPid > 0 -> DetectorStatus.danger()
                        else -> DetectorStatus.allClear()
                    },
                ),
                headerFact(
                    fact = ArtRuntimeHeaderFact.THREADS,
                    value = when {
                        !report.taskListReadable || report.totalTaskCount == 0 ->
                            text(ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
                        report.signals.any { it.probe == ArtRuntimeProbeKind.TASK_THREADS } ->
                            countText(report.totalTaskCount)
                        !report.taskAuditComplete -> text(
                            ArtRuntimeCopyKey.VALUE_PARTIAL,
                            count(report.totalTaskCount),
                        )
                        else -> countText(report.totalTaskCount)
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

    private fun placeholderFacts(
        value: UiText,
        status: DetectorStatus,
    ): List<ArtRuntimeHeaderFactCopy> = ArtRuntimeHeaderFact.entries.map { fact ->
        headerFact(fact, value, status)
    }

    private fun headerFact(
        fact: ArtRuntimeHeaderFact,
        value: UiText,
        status: DetectorStatus,
    ): ArtRuntimeHeaderFactCopy = ArtRuntimeHeaderFactCopy(
        fact = fact,
        label = text(factKey(fact)),
        value = value,
        status = status,
    )

    private fun factKey(fact: ArtRuntimeHeaderFact): ArtRuntimeCopyKey = when (fact) {
        ArtRuntimeHeaderFact.METHODS -> ArtRuntimeCopyKey.FACT_METHODS
        ArtRuntimeHeaderFact.DEBUGGER -> ArtRuntimeCopyKey.FACT_DEBUGGER
        ArtRuntimeHeaderFact.TRACER -> ArtRuntimeCopyKey.FACT_TRACER
        ArtRuntimeHeaderFact.THREADS -> ArtRuntimeCopyKey.FACT_THREADS
    }

    private fun buildMetrics(report: ArtRuntimeReport): List<ArtRuntimeMetricCopy> {
        if (report.stage != ArtRuntimeStage.READY) return emptyList()
        val denominator = report.expectedMethodCount.coerceAtLeast(report.auditedMethodCount)
        return listOf(
            metric(
                kind = ArtRuntimeMetricKind.AUDITED_METHODS,
                value = text(
                    ArtRuntimeCopyKey.VALUE_METHOD_RATIO,
                    count(report.auditedMethodCount - report.nativeFlaggedMethodCount),
                    count(denominator),
                ),
                status = when {
                    report.nativeFlaggedMethodCount > 0 -> DetectorStatus.danger()
                    !report.methodAuditComplete -> DetectorStatus.info(InfoKind.SUPPORT)
                    else -> DetectorStatus.allClear()
                },
            ),
            metric(
                kind = ArtRuntimeMetricKind.SECCOMP_MODE,
                value = when (report.seccompMode) {
                    2 -> text(ArtRuntimeCopyKey.VALUE_SECCOMP_BPF)
                    1 -> text(ArtRuntimeCopyKey.VALUE_SECCOMP_STRICT)
                    0 -> text(ArtRuntimeCopyKey.VALUE_SECCOMP_OFF)
                    else -> text(ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
                },
                status = when (report.seccompMode) {
                    2, 1 -> DetectorStatus.allClear()
                    0 -> DetectorStatus.warning()
                    else -> DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
            metric(
                kind = ArtRuntimeMetricKind.ART_DAEMONS,
                value = if (report.taskListReadable && report.totalTaskCount > 0) {
                    countText(report.artDaemonThreadCount)
                } else {
                    text(ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
                },
                status = if (report.taskAuditComplete) {
                    DetectorStatus.allClear()
                } else {
                    DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
        )
    }

    private fun metric(
        kind: ArtRuntimeMetricKind,
        value: UiText,
        status: DetectorStatus,
    ): ArtRuntimeMetricCopy = ArtRuntimeMetricCopy(
        kind = kind,
        label = text(metricKey(kind)),
        value = value,
        status = status,
    )

    private fun metricKey(kind: ArtRuntimeMetricKind): ArtRuntimeCopyKey = when (kind) {
        ArtRuntimeMetricKind.AUDITED_METHODS -> ArtRuntimeCopyKey.METRIC_JAVA_METHODS
        ArtRuntimeMetricKind.SECCOMP_MODE -> ArtRuntimeCopyKey.METRIC_SECCOMP
        ArtRuntimeMetricKind.ART_DAEMONS -> ArtRuntimeCopyKey.METRIC_ART_DAEMONS
    }

    private fun buildSections(report: ArtRuntimeReport): List<ArtRuntimeSectionCopy> = listOf(
        ArtRuntimeSectionCopy(
            kind = ArtRuntimeSectionKind.TELEMETRY,
            title = text(ArtRuntimeCopyKey.SECTION_TELEMETRY),
        ),
        ArtRuntimeSectionCopy(
            kind = ArtRuntimeSectionKind.SIGNALS,
            title = text(ArtRuntimeCopyKey.SECTION_SIGNALS),
            rows = rows.signalRows(report),
        ),
        ArtRuntimeSectionCopy(
            kind = ArtRuntimeSectionKind.METHODS,
            title = text(ArtRuntimeCopyKey.SECTION_METHODS),
            rows = rows.methodRows(report),
        ),
        ArtRuntimeSectionCopy(
            kind = ArtRuntimeSectionKind.SCAN,
            title = text(ArtRuntimeCopyKey.SECTION_SCAN),
            rows = rows.scanRows(report),
        ),
    )

    private fun text(key: ArtRuntimeCopyKey, vararg args: TextArg): UiText =
        UiText.Message(key, args.toList())

    private fun plural(key: ArtRuntimeCopyKey, amount: Int, vararg args: TextArg): UiText =
        UiText.Plural(key, amount.toLong(), args.toList())

    private fun count(value: Int): TextArg = TextArg.Count(value.toLong())

    private fun countText(value: Int): UiText = text(ArtRuntimeCopyKey.VALUE_COUNT, count(value))

    private fun raw(value: String): TextArg = TextArg.Literal(value)
}
