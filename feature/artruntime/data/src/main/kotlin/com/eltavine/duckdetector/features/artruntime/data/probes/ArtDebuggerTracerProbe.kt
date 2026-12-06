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

import android.os.Debug
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSignal
import java.io.File

data class ArtDebuggerTracerProbeResult(
    val statusReadable: Boolean,
    val debuggerConnected: Boolean,
    val waitingForDebugger: Boolean,
    val tracerPid: Int,
    val seccompMode: Int,
    val signals: List<ArtRuntimeSignal>,
)

class ArtDebuggerTracerProbe(
    private val statusFile: File = File("/proc/self/status"),
) {

    fun run(isAppDebuggable: Boolean): ArtDebuggerTracerProbeResult {
        val statusLines = runCatching { statusFile.readLines() }.getOrNull()
        val debuggerConnected = runCatching { Debug.isDebuggerConnected() }.getOrDefault(false)
        val waitingForDebugger = runCatching { Debug.waitingForDebugger() }.getOrDefault(false)
        return evaluate(
            statusLines = statusLines,
            debuggerConnected = debuggerConnected,
            waitingForDebugger = waitingForDebugger,
            isAppDebuggable = isAppDebuggable,
        )
    }

    internal fun evaluate(
        statusLines: List<String>?,
        debuggerConnected: Boolean,
        waitingForDebugger: Boolean,
        isAppDebuggable: Boolean,
    ): ArtDebuggerTracerProbeResult {
        var sawTracerPid = false
        var tracerPidInvalid = false
        var parsedTracerPid = -1
        var seccompMode = -1

        statusLines?.forEach { line ->
            when {
                line.startsWith("TracerPid:") -> {
                    val value = line.substringAfter(':').trim().toIntOrNull()
                    if (sawTracerPid || value == null || value < 0) {
                        tracerPidInvalid = true
                    } else {
                        sawTracerPid = true
                        parsedTracerPid = value
                    }
                }
                line.startsWith("Seccomp:") -> {
                    val value = line.substringAfter(':').trim().toIntOrNull()
                    seccompMode = if (value != null && value >= 0) value else -1
                }
            }
        }
        val tracerPid = if (sawTracerPid && !tracerPidInvalid) parsedTracerPid else -1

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
            )
        }

        if (debuggerConnected || waitingForDebugger) {
            val severity = if (isAppDebuggable) {
                ArtRuntimeSeverity.WARNING
            } else {
                ArtRuntimeSeverity.DANGER
            }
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
            )
        }

        if (seccompMode == 0) {
            signals += ArtRuntimeSignal(
                id = "proc_seccomp_disabled",
                probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                label = "App seccomp filter",
                value = "Disabled",
                severity = ArtRuntimeSeverity.WARNING,
                detail = "/proc/self/status reports Seccomp=0; Zygote normally installs seccomp-bpf (Seccomp=2) for untrusted apps.",
                detailMonospace = true,
            )
        }

        return ArtDebuggerTracerProbeResult(
            statusReadable = statusLines != null,
            debuggerConnected = debuggerConnected,
            waitingForDebugger = waitingForDebugger,
            tracerPid = tracerPid,
            seccompMode = seccompMode,
            signals = signals,
        )
    }
}
