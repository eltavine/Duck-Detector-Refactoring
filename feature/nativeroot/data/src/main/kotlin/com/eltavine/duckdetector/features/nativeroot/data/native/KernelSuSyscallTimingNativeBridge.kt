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

package com.eltavine.duckdetector.features.nativeroot.data.native

import com.eltavine.duckdetector.core.native.DuckDetectorNativeLibrary
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuSyscallTimingObservation
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuSyscallTimingState

class KernelSuSyscallTimingNativeBridge {
    fun collect(): KernelSuSyscallTimingObservation {
        if (!DuckDetectorNativeLibrary.isLoaded) {
            return KernelSuSyscallTimingObservation(
                KernelSuSyscallTimingState.UNAVAILABLE, detail = "Native library not loaded")
        }
        return try {
            parse(nativeCollect())
        } catch (error: Exception) {
            KernelSuSyscallTimingObservation(KernelSuSyscallTimingState.UNAVAILABLE,
                detail = error.javaClass.simpleName)
        } catch (_: LinkageError) {
            KernelSuSyscallTimingObservation(KernelSuSyscallTimingState.UNAVAILABLE,
                detail = "Native probe unavailable")
        }
    }

    internal fun parse(raw: LongArray): KernelSuSyscallTimingObservation {
        require(raw.size == 12 && raw[0] == 2L)
        require(raw[1] in 0..3 && raw[2] in 0..10_000 && raw[3] in -1..1023)
        require(raw[4] in 0..1 && raw[5] in 0..1)
        require(raw[7] in 0..10_000 && raw[8] in 0..10_000)
        require(raw[9] in 0..10_000 && raw[10] in 0..KernelSuSyscallTimingObservation.MAX_ATTEMPTS.toLong())
        require(raw[11] in 0..1)
        val state = when (raw[1]) {
            0L -> KernelSuSyscallTimingState.MEASURED
            1L -> KernelSuSyscallTimingState.UNSUPPORTED
            3L -> KernelSuSyscallTimingState.INCONCLUSIVE
            else -> KernelSuSyscallTimingState.UNAVAILABLE
        }
        require((state != KernelSuSyscallTimingState.MEASURED && state != KernelSuSyscallTimingState.INCONCLUSIVE) ||
            raw[6] > 0L)
        val controlAnomalies = raw[9].toInt()
        val attempts = raw[10].toInt()
        val frequencyStepped = raw[11] == 1L
        val detail = when (state) {
            KernelSuSyscallTimingState.UNSUPPORTED -> "Requires an AArch64 process"
            KernelSuSyscallTimingState.UNAVAILABLE -> "Native timing thread could not complete"
            KernelSuSyscallTimingState.INCONCLUSIVE -> {
                val reasons = buildList {
                    if (frequencyStepped) add("CPU scaling_cur_freq changed during sampling")
                    if (controlAnomalies > KernelSuSyscallTimingObservation.MAX_CONTROL_ANOMALIES) {
                        add("same-syscall control exceeded bound ($controlAnomalies/${KernelSuSyscallTimingObservation.MAX_CONTROL_ANOMALIES})")
                    }
                }.ifEmpty { listOf("timing stability check failed") }
                "Inconclusive after $attempts attempt(s): ${reasons.joinToString("; ")}"
            }
            else -> ""
        }
        return KernelSuSyscallTimingObservation(
            state = state,
            anomalies = raw[2].toInt(),
            cpu = raw[3].toInt(),
            affinityBound = raw[4] == 1L,
            affinityRestored = raw[5] == 1L,
            frequencyHz = raw[6].toULong(),
            faccessatFailures = raw[7].toInt(),
            fchownatFailures = raw[8].toInt(),
            controlAnomalies = controlAnomalies,
            attempts = attempts,
            frequencyStepped = frequencyStepped,
            detail = detail,
        )
    }

    private external fun nativeCollect(): LongArray
}
