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

package com.eltavine.duckdetector.features.nativeroot.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuSyscallTimingObservation
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuSyscallTimingState
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootDetailRowModel

internal fun kernelSuSyscallTimingRow(observation: KernelSuSyscallTimingObservation): NativeRootDetailRowModel {
    val value = when {
        observation.detected -> "Timing anomaly ${observation.anomalies}/10000 (>7000)"
        observation.state == KernelSuSyscallTimingState.MEASURED ->
            if (observation.affinityRestored) "Below threshold ${observation.anomalies}/10000"
            else "Inconclusive: CPU affinity cleanup"
        observation.state == KernelSuSyscallTimingState.INCONCLUSIVE ->
            "Inconclusive: unstable CPU frequency/control"
        observation.state == KernelSuSyscallTimingState.UNSUPPORTED -> "Unsupported ABI"
        observation.state == KernelSuSyscallTimingState.NOT_REQUESTED -> "Not run"
        else -> "Unavailable"
    }
    val detail = buildString {
        appendLine("Independent faccessat(48) / fchownat(54) CNTVCT_EL0 timing probe; not the prctl timing test.")
        appendLine("10000 samples per syscall, bracketed by a same-syscall fchownat control and scaling_cur_freq check.")
        appendLine("Rule: count(sorted_faccessat[i] > sorted_fchownat[i] + 1) > 7000 (strict).")
        appendLine("status=${observation.state}; anomalies=${observation.anomalies}/10000; threshold=7000")
        appendLine("controlAnomalies=${observation.controlAnomalies}/10000; maxControl=1000; attempts=${observation.attempts}; freqStepped=${observation.frequencyStepped}")
        appendLine("cpu=${observation.cpu}; bound=${observation.affinityBound}; restored=${observation.affinityRestored}")
        appendLine("counterFrequencyHz=${observation.frequencyHz}; unit=CNTVCT ticks")
        appendLine("syscallErrors: faccessat=${observation.faccessatFailures}/10000; fchownat=${observation.fchownatFailures}/10000")
        appendLine("Positive is a timing anomaly, not a confirmed KernelSU or root-family identity.")
        if (observation.detail.isNotEmpty()) append(observation.detail)
    }.trimEnd()
    return NativeRootDetailRowModel(
        "kernelSuSyscallTiming", value,
        when {
            observation.detected -> DetectorStatus.danger()
            observation.state == KernelSuSyscallTimingState.MEASURED && observation.affinityRestored ->
                DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        },
        detail = detail, hiddenCopyText = detail, detailMonospace = true,
    )
}
