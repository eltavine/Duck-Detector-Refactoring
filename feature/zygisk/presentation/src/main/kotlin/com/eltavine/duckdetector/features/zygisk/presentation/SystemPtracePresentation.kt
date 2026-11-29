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

import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceObservation
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceVerdict
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskDetailRowModel
import com.eltavine.duckdetector.features.zygisk.presentation.model.ZygiskRowIcon

internal fun systemPtraceRows(observation: SystemPtraceObservation): List<ZygiskDetailRowModel> {
    if (!observation.requested) return emptyList()
    val analysis = observation.analysis
    return analysis.targets.map { result ->
        ZygiskDetailRowModel(
            label = "${result.target.label} ptrace (I/O)",
            value = result.verdict.label,
            status = result.status,
            icon = ZygiskRowIcon.CROSS_PROCESS,
            detail = buildString {
                when (result.verdict) {
                    SystemPtraceVerdict.TRACED -> appendLine(
                        "The read count fits ${result.tracedThreads} traced thread(s) among ${result.threads} threads under the calibrated model."
                    )
                    SystemPtraceVerdict.UNTRACED -> appendLine(
                        "The read count fits ${result.threads} untraced threads under the calibrated model."
                    )
                    else -> appendLine("This process could not be classified; no clean or traced conclusion was made.")
                }
                appendLine("pid=${result.pid}; Android API=${observation.api}; reads=${result.reads}")
                appendLine("Controls: untraced=${observation.baseline}; traced=${observation.tracedControl}")
                appendLine("Calibration: threads=${observation.calibrationThreads}; reads=${observation.calibrationReads}; per-thread=${analysis.perThread}")
                if (observation.error.isNotBlank()) appendLine("Collection: ${observation.error}")
                append("Uses crash_dump and /proc/self/io, without reading logcat. " +
                    "The zygote target is the parent shared by this app and its isolated service. " +
                    "Changing threads or different proc read paths can cause false positives; an unreadable tracer cmdline can hide tracing. " +
                    "This does not identify an injection or root framework.")
            },
        )
    }
}
