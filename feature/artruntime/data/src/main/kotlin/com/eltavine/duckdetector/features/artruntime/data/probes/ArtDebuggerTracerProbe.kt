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

package com.eltavine.duckdetector.features.artruntime.data.probes

import com.eltavine.duckdetector.core.platform.ProcessDebuggerStateProbe
import com.eltavine.duckdetector.core.platform.ProcStatusParser
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignal
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignalSemantics
import java.io.File

data class ArtDebuggerTracerProbeResult(
    val statusReadable: Boolean,
    val debuggerConnected: Boolean,
    val waitingForDebugger: Boolean,
    val tracerPid: Int,
    val seccompMode: Int,
    val signals: List<ArtRuntimeSignal>,
    val debuggerStateAvailable: Boolean = true,
)

class ArtDebuggerTracerProbe(
    private val statusFile: File = File("/proc/self/status"),
) {

    fun run(isAppDebuggable: Boolean): ArtDebuggerTracerProbeResult {
        val statusLines = runCatching { statusFile.readLines() }.getOrNull()
        val debugger = ProcessDebuggerStateProbe.collect()
        val debuggerConnected = debugger.connected
        val waitingForDebugger = debugger.waiting
        return evaluate(
            statusLines = statusLines,
            debuggerConnected = debuggerConnected,
            waitingForDebugger = waitingForDebugger,
            isAppDebuggable = isAppDebuggable,
            debuggerStateAvailable = debugger.fullyAvailable,
        )
    }

    internal fun evaluate(
        statusLines: List<String>?,
        debuggerConnected: Boolean,
        waitingForDebugger: Boolean,
        isAppDebuggable: Boolean,
        debuggerStateAvailable: Boolean = true,
    ): ArtDebuggerTracerProbeResult {
        val process = ProcStatusParser.parse(statusLines)
        val tracerPid = process.tracerPid
        val seccompMode = process.seccompMode

        val signals = mutableListOf<ArtRuntimeSignal>()
        if (tracerPid > 0) {
            signals += ArtRuntimeSignal(
                id = "proc_tracer_pid",
                probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                label = "ptrace TracerPid",
                value = "PID $tracerPid",
                severity = ArtRuntimeSeverity.DANGER,
                detail = "/proc/self/status reports TracerPid=$tracerPid attached to the current app process.",
                detailMonospace = true,
                semantics = ArtRuntimeSignalSemantics.TracerPid(tracerPid),
            )
        }

        if (debuggerConnected || waitingForDebugger) {
            // A connected debugger is evidence even in debuggable builds.
            // Waiting for a debugger is not evidence of an attached session.
            val severity = if (debuggerConnected) ArtRuntimeSeverity.DANGER else ArtRuntimeSeverity.WARNING
            signals += ArtRuntimeSignal(
                id = "vm_jdwp_debugger",
                probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                label = "ART JDWP session",
                value = if (debuggerConnected) "Connected" else "Waiting",
                severity = severity,
                detail = buildString {
                    append("Debug.isDebuggerConnected=$debuggerConnected, waitingForDebugger=$waitingForDebugger")
                    append(if (isAppDebuggable) " (FLAG_DEBUGGABLE=true)" else " (FLAG_DEBUGGABLE=false)")
                },
                detailMonospace = true,
                semantics = ArtRuntimeSignalSemantics.Jdwp(
                    connected = debuggerConnected,
                    waiting = waitingForDebugger,
                    appDebuggable = isAppDebuggable,
                ),
            )
        }

        if (seccompMode == 0) {
            signals += ArtRuntimeSignal(
                id = "proc_seccomp_disabled",
                probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                label = "App seccomp filter",
                value = "Disabled",
                severity = ArtRuntimeSeverity.WARNING,
                detail = "/proc/self/status reports Seccomp=0; investigate the system policy. This is not proof of an ART hook.",
                detailMonospace = true,
                semantics = ArtRuntimeSignalSemantics.SeccompDisabled,
            )
        }

        return ArtDebuggerTracerProbeResult(
            statusReadable = statusLines != null,
            debuggerConnected = debuggerConnected,
            waitingForDebugger = waitingForDebugger,
            tracerPid = tracerPid,
            seccompMode = seccompMode,
            signals = signals,
            debuggerStateAvailable = debuggerStateAvailable,
        )
    }
}
