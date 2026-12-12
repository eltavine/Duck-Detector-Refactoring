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

package com.eltavine.duckdetector.core.platform

/** Missing or invalid values are unknown (-1), never silently zero. */
public data class ProcStatusObservation(
    public val tracerPid: Int = -1,
    public val seccompMode: Int = -1,
)

public object ProcStatusParser {
    public fun parse(lines: List<String>?): ProcStatusObservation {
        var sawTracerPid = false
        var invalidTracerPid = false
        var tracerPid = -1
        var seccompMode = -1
        lines?.forEach { line ->
            when {
                line.startsWith("TracerPid:") -> {
                    val value = line.substringAfter(':').trim().toIntOrNull()
                    if (sawTracerPid || value == null || value < 0) {
                        invalidTracerPid = true
                    } else {
                        sawTracerPid = true
                        tracerPid = value
                    }
                }
                line.startsWith("Seccomp:") -> {
                    val value = line.substringAfter(':').trim().toIntOrNull()
                    seccompMode = value?.takeIf { it in 0..2 } ?: -1
                }
            }
        }
        return ProcStatusObservation(
            tracerPid = if (sawTracerPid && !invalidTracerPid) tracerPid else -1,
            seccompMode = seccompMode,
        )
    }
}
