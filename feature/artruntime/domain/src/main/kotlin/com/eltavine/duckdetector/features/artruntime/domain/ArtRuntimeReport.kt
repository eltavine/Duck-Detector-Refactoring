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

package com.eltavine.duckdetector.features.artruntime.domain

enum class ArtRuntimeStage {
    LOADING,
    READY,
    FAILED,
}

/**
 * Machine-readable cause of a [ArtRuntimeStage.FAILED] report.
 *
 * [MESSAGE] is an unclassified diagnostic that must be shown verbatim; [PROBE_FAILED] marks an
 * unexpected exception thrown while collecting evidence, with the technical detail kept in
 * [ArtRuntimeReport.errorMessage].
 */
enum class ArtRuntimeFailureKind {
    MESSAGE,
    PROBE_FAILED,
}

enum class ArtRuntimeSeverity(val label: String) {
    DANGER("Danger"),
    WARNING("Review"),
}

enum class ArtRuntimeProbeKind(val label: String) {
    METHOD_MODIFIERS("Framework method modifiers"),
    DEBUGGER_TRACER("VM debugger & TracerPid"),
    TASK_THREADS("Process task threads"),
}

enum class ArtRuntimeMethodOutcome {
    CLEAN,
    WARNING,
    DETECTED,
    SUPPORT,
}

enum class ArtRuntimeThreadCategory(val label: String) {
    ART_DAEMON("ART runtime daemons"),
    INSTRUMENTATION_SUSPECT("Instrumentation / agent threads"),
    APP_AND_NATIVE("Application & native threads"),
}

data class ArtRuntimeSignal(
    val id: String,
    val probe: ArtRuntimeProbeKind,
    val label: String,
    val value: String,
    val severity: ArtRuntimeSeverity,
    val detail: String,
    val detailMonospace: Boolean = false,
    val semantics: ArtRuntimeSignalSemantics? = null,
)

data class ArtRuntimeMethodResult(
    val probe: ArtRuntimeProbeKind,
    val summary: String,
    val outcome: ArtRuntimeMethodOutcome,
    val detail: String,
    val summaryCopy: ArtRuntimeMethodSummary? = null,
    val detailCopy: ArtRuntimeMethodDetail? = null,
) {
    val label: String get() = probe.label
}

data class ArtRuntimeThreadEntry(
    val category: ArtRuntimeThreadCategory,
    val name: String,
    val summary: String,
)

data class ArtRuntimeReport(
    val stage: ArtRuntimeStage,
    val probed: Boolean,
    val isAppDebuggable: Boolean = false,
    val expectedMethodCount: Int = DEFAULT_EXPECTED_METHOD_COUNT,
    val auditedMethodCount: Int = 0,
    val failedMethodCount: Int = 0,
    val nativeFlaggedMethodCount: Int = 0,
    val debuggerConnected: Boolean = false,
    val waitingForDebugger: Boolean = false,
    val statusReadable: Boolean = false,
    val tracerPid: Int = -1,
    val seccompMode: Int = -1,
    val taskListReadable: Boolean = false,
    val totalTaskCount: Int = 0,
    val unreadableTaskCount: Int = 0,
    val artDaemonThreadCount: Int = 0,
    val signals: List<ArtRuntimeSignal> = emptyList(),
    val methods: List<ArtRuntimeMethodResult> = emptyList(),
    val threadEntries: List<ArtRuntimeThreadEntry> = emptyList(),
    val unavailableReason: String? = null,
    val unavailableKind: ArtRuntimeUnavailableReason? = null,
    val errorMessage: String? = null,
    val failureKind: ArtRuntimeFailureKind = ArtRuntimeFailureKind.MESSAGE,
) {
    val dangerCount: Int
        get() = signals.count { it.severity == ArtRuntimeSeverity.DANGER }

    val warningCount: Int
        get() = signals.count { it.severity == ArtRuntimeSeverity.WARNING }

    val methodAuditComplete: Boolean
        get() = expectedMethodCount > 0 &&
            auditedMethodCount == expectedMethodCount &&
            failedMethodCount == 0

    val tracerAuditComplete: Boolean
        get() = statusReadable && tracerPid >= 0

    val taskAuditComplete: Boolean
        get() = taskListReadable && totalTaskCount > 0 && unreadableTaskCount == 0

    val hasReducedCoverage: Boolean
        get() = !probed || !methodAuditComplete || !tracerAuditComplete || !taskAuditComplete ||
            methods.any { it.outcome == ArtRuntimeMethodOutcome.SUPPORT }

    companion object {
        const val DEFAULT_EXPECTED_METHOD_COUNT = 6

        fun loading(): ArtRuntimeReport = ArtRuntimeReport(
            stage = ArtRuntimeStage.LOADING,
            probed = false,
        )

        fun failed(
            message: String,
            failureKind: ArtRuntimeFailureKind = ArtRuntimeFailureKind.MESSAGE,
        ): ArtRuntimeReport = ArtRuntimeReport(
            stage = ArtRuntimeStage.FAILED,
            probed = false,
            errorMessage = message,
            failureKind = failureKind,
        )
    }
}
