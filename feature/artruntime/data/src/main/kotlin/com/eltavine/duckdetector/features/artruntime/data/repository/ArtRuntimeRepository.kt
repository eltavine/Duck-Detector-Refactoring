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

package com.eltavine.duckdetector.features.artruntime.data.repository

import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.evidence.FailureName
import com.eltavine.duckdetector.features.artruntime.data.probes.ArtDebuggerTracerProbe
import com.eltavine.duckdetector.features.artruntime.data.probes.ArtFrameworkMethodFlagProbe
import com.eltavine.duckdetector.features.artruntime.data.probes.ArtRuntimeThreadAuditProbe
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeFailureKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodDetail
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodOutcome
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodResult
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodSummary
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeUnavailableReason
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Collects ART Runtime evidence off the main thread; a probe that throws becomes a FAILED report. */
class ArtRuntimeRepository(
    private val isAppDebuggable: Boolean = false,
    private val methodFlagProbe: ArtFrameworkMethodFlagProbe = ArtFrameworkMethodFlagProbe(),
    private val debuggerTracerProbe: ArtDebuggerTracerProbe = ArtDebuggerTracerProbe(),
    private val threadAuditProbe: ArtRuntimeThreadAuditProbe = ArtRuntimeThreadAuditProbe(),
) : DetectorScanner<ArtRuntimeReport> {

    override suspend fun scan(): ArtRuntimeReport = withContext(Dispatchers.IO) {
        try {
            collect()
        } catch (cancellation: CancellationException) {
            throw cancellation
        } catch (failure: Exception) {
            ArtRuntimeReport.failed(
                message = FailureName.describe(failure),
                failureKind = ArtRuntimeFailureKind.PROBE_FAILED,
            )
        }
    }

    internal fun collect(): ArtRuntimeReport {
        val methodResult = methodFlagProbe.run()
        val debuggerResult = debuggerTracerProbe.run(isAppDebuggable)
        val threadResult = threadAuditProbe.run()

        val probed = methodResult.auditedCount > 0 ||
            debuggerResult.tracerPid >= 0 ||
            debuggerResult.seccompMode >= 0 ||
            threadResult.totalTaskCount > 0

        val signals = buildList {
            addAll(methodResult.signals)
            addAll(debuggerResult.signals)
            addAll(threadResult.signals)
        }

        val methods = listOf(
            ArtRuntimeMethodResult(
                probe = ArtRuntimeProbeKind.METHOD_MODIFIERS,
                summary = when {
                    methodResult.nativeFlaggedCount > 0 -> "${methodResult.nativeFlaggedCount} native-flagged"
                    methodResult.auditedCount == 0 -> "Unavailable"
                    methodResult.failedCount > 0 || methodResult.auditedCount < methodResult.expectedCount ->
                        "${methodResult.auditedCount}/${methodResult.expectedCount} partial"
                    else -> "${methodResult.auditedCount} clean"
                },
                outcome = when {
                    methodResult.nativeFlaggedCount > 0 -> ArtRuntimeMethodOutcome.DETECTED
                    methodResult.auditedCount == 0 ||
                        methodResult.failedCount > 0 ||
                        methodResult.auditedCount < methodResult.expectedCount ->
                        ArtRuntimeMethodOutcome.SUPPORT
                    else -> ArtRuntimeMethodOutcome.CLEAN
                },
                detail = "Verifies that pure-Java AOSP lifecycle and ClassLoader methods do not carry kAccNative (Modifier.NATIVE) from ArtMethod flag hooks.",
                detailCopy = ArtRuntimeMethodDetail.MODIFIER_FLAGS,
                summaryCopy = when {
                    methodResult.nativeFlaggedCount > 0 ->
                        ArtRuntimeMethodSummary.NativeFlagged(methodResult.nativeFlaggedCount)
                    methodResult.auditedCount == 0 -> ArtRuntimeMethodSummary.Unavailable
                    methodResult.failedCount > 0 || methodResult.auditedCount < methodResult.expectedCount ->
                        ArtRuntimeMethodSummary.CountPartial(
                            methodResult.auditedCount,
                            methodResult.expectedCount,
                        )
                    else -> ArtRuntimeMethodSummary.CleanWithCount(methodResult.auditedCount)
                },
            ),
            ArtRuntimeMethodResult(
                probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                summary = when {
                    debuggerResult.signals.any { it.severity == ArtRuntimeSeverity.DANGER } -> "Attached"
                    debuggerResult.signals.isNotEmpty() -> "Review"
                    !debuggerResult.statusReadable -> "Unavailable"
                    debuggerResult.tracerPid < 0 -> "Partial"
                    else -> "Clean"
                },
                outcome = when {
                    debuggerResult.signals.any { it.severity == ArtRuntimeSeverity.DANGER } ->
                        ArtRuntimeMethodOutcome.DETECTED
                    debuggerResult.signals.isNotEmpty() -> ArtRuntimeMethodOutcome.WARNING
                    !debuggerResult.statusReadable || debuggerResult.tracerPid < 0 ->
                        ArtRuntimeMethodOutcome.SUPPORT
                    else -> ArtRuntimeMethodOutcome.CLEAN
                },
                detail = "Correlates Debug.isDebuggerConnected() and waitingForDebugger() with /proc/self/status TracerPid and Seccomp filter state.",
                detailCopy = ArtRuntimeMethodDetail.DEBUGGER_TRACER,
                summaryCopy = when {
                    debuggerResult.signals.any { it.severity == ArtRuntimeSeverity.DANGER } ->
                        ArtRuntimeMethodSummary.Attached
                    debuggerResult.signals.isNotEmpty() -> ArtRuntimeMethodSummary.Review
                    !debuggerResult.statusReadable -> ArtRuntimeMethodSummary.Unavailable
                    debuggerResult.tracerPid < 0 -> ArtRuntimeMethodSummary.TracerPartial
                    else -> ArtRuntimeMethodSummary.Clean
                },
            ),
            ArtRuntimeMethodResult(
                probe = ArtRuntimeProbeKind.TASK_THREADS,
                summary = when {
                    threadResult.signals.any { it.severity == ArtRuntimeSeverity.DANGER } -> "Agent hit"
                    threadResult.signals.isNotEmpty() -> "GLib pair"
                    !threadResult.taskListReadable || threadResult.totalTaskCount == 0 -> "Unavailable"
                    threadResult.unreadableTaskCount > 0 ->
                        "${threadResult.totalTaskCount} read · ${threadResult.unreadableTaskCount} unreadable"
                    else -> "${threadResult.totalTaskCount} clean"
                },
                outcome = when {
                    threadResult.signals.any { it.severity == ArtRuntimeSeverity.DANGER } ->
                        ArtRuntimeMethodOutcome.DETECTED
                    threadResult.signals.isNotEmpty() -> ArtRuntimeMethodOutcome.WARNING
                    !threadResult.taskListReadable ||
                        threadResult.totalTaskCount == 0 ||
                        threadResult.unreadableTaskCount > 0 ->
                        ArtRuntimeMethodOutcome.SUPPORT
                    else -> ArtRuntimeMethodOutcome.CLEAN
                },
                detail = "Enumerates /proc/self/task/*/comm across ART-attached and native worker threads for instrumentation event loops.",
                detailCopy = ArtRuntimeMethodDetail.TASK_THREADS,
                summaryCopy = when {
                    threadResult.signals.any { it.severity == ArtRuntimeSeverity.DANGER } ->
                        ArtRuntimeMethodSummary.AgentHit
                    threadResult.signals.isNotEmpty() -> ArtRuntimeMethodSummary.GlibPair
                    !threadResult.taskListReadable || threadResult.totalTaskCount == 0 ->
                        ArtRuntimeMethodSummary.Unavailable
                    threadResult.unreadableTaskCount > 0 ->
                        ArtRuntimeMethodSummary.ReadPartial(
                            threadResult.totalTaskCount,
                            threadResult.unreadableTaskCount,
                        )
                    else -> ArtRuntimeMethodSummary.CleanWithCount(threadResult.totalTaskCount)
                },
            ),
        )

        return ArtRuntimeReport(
            stage = ArtRuntimeStage.READY,
            probed = probed,
            isAppDebuggable = isAppDebuggable,
            expectedMethodCount = methodResult.expectedCount,
            auditedMethodCount = methodResult.auditedCount,
            failedMethodCount = methodResult.failedCount,
            nativeFlaggedMethodCount = methodResult.nativeFlaggedCount,
            debuggerConnected = debuggerResult.debuggerConnected,
            waitingForDebugger = debuggerResult.waitingForDebugger,
            statusReadable = debuggerResult.statusReadable,
            tracerPid = debuggerResult.tracerPid,
            seccompMode = debuggerResult.seccompMode,
            taskListReadable = threadResult.taskListReadable,
            totalTaskCount = threadResult.totalTaskCount,
            unreadableTaskCount = threadResult.unreadableTaskCount,
            artDaemonThreadCount = threadResult.artDaemonThreadCount,
            signals = signals,
            methods = methods,
            threadEntries = threadResult.entries,
            unavailableReason = if (!probed) {
                "ART method metadata and /proc/self runtime files could not be observed."
            } else {
                null
            },
            unavailableKind = if (!probed) {
                ArtRuntimeUnavailableReason.RUNTIME_FILES_UNOBSERVED
            } else {
                null
            },
        )
    }
}
