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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.nativeroot.domain.InitRcTimingCollection
import com.eltavine.duckdetector.features.nativeroot.domain.InitRcTimingObservation
import com.eltavine.duckdetector.features.nativeroot.domain.InitRcTimingVerdict
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuSyscallTimingObservation
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuSyscallTimingState
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuTimingCollection
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuTimingObservation
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuTimingVerdict
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuWrapperLeakObservation
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.SrcuTimingCollection
import com.eltavine.duckdetector.features.nativeroot.domain.SrcuTimingObservation
import com.eltavine.duckdetector.features.nativeroot.domain.SrcuTimingVerdict
import com.eltavine.duckdetector.features.nativeroot.domain.WrapperLeakCollection
import com.eltavine.duckdetector.features.nativeroot.domain.WrapperLeakVerdict
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootDetailRowCopy
import java.util.Locale

private fun expArg(value: Any): TextArg = when (value) {
    is TextArg -> value
    is UiText -> TextArg.Nested(value)
    else -> TextArg.Literal(value.toString())
}
private fun msg(key: NativeRootCopyId, vararg args: Any) = UiText.Message(key, args.map(::expArg))

/** Label, localized value and localized prose for every optional experiment row. */
internal fun initRcTimingCopy(observation: InitRcTimingObservation): NativeRootDetailRowCopy {
    val analysis = observation.analysis
    val valueKey = when (observation.collection) {
        InitRcTimingCollection.NOT_RUN -> NativeRootCopyId.INITRC_VALUE_NOT_RUN
        InitRcTimingCollection.UNSUPPORTED_ABI -> NativeRootCopyId.INITRC_VALUE_UNSUPPORTED_ABI
        InitRcTimingCollection.COLLECTED -> when (analysis.verdict) {
            InitRcTimingVerdict.REPEATABLE_INTERACTION -> NativeRootCopyId.INITRC_VALUE_REPEATABLE
            InitRcTimingVerdict.NO_REPEATABLE_INTERACTION -> NativeRootCopyId.INITRC_VALUE_NOT_REPEATABLE
            else -> NativeRootCopyId.INITRC_VALUE_INCONCLUSIVE
        }
        InitRcTimingCollection.TIMED_OUT -> NativeRootCopyId.INITRC_VALUE_TIMED_OUT
        InitRcTimingCollection.CLEANUP_FAILED -> NativeRootCopyId.INITRC_VALUE_CLEANUP_FAILED
        else -> NativeRootCopyId.VALUE_UNAVAILABLE
    }
    val raw = buildString {
        append("Collection: ${observation.collection}; errno=${observation.errorNumber}; CPU=${observation.cpu}\n")
        append("Cleanup: ${observation.cleanupCompleted}; cleanup errno=${observation.cleanupErrorNumber}\n")
        append("Complete rounds: ${observation.rounds.size}/32; calls/batch=${observation.iterations}")
        if (analysis.orderMediansNanos.isNotEmpty()) {
            append("\nMedian interaction: ${formatNs(analysis.medianContrastNanos)} ns/call; MAD: ${formatNs(analysis.madNanos)}")
            append("\nPositive rounds: ${analysis.positiveRounds}/32")
            append("\nOrder medians (ns/call): ${analysis.orderMediansNanos.joinToString { formatNs(it) }}")
        }
        if (observation.failureDetail.isNotBlank()) append("\n${observation.failureDetail}")
        if (observation.rounds.isNotEmpty()) {
            append("\nRaw batch ns: round / duck-data / duck-init / init-data / init-init")
            observation.rounds.forEachIndexed { index, round ->
                append("\n$index\t${round.durations.joinToString("\t")}")
            }
        }
    }
    return NativeRootDetailRowCopy(
        label = msg(NativeRootCopyId.METHOD_INIT_RC_TIMING_LABEL),
        value = msg(valueKey),
        detail = msg(NativeRootCopyId.INITRC_DETAIL, TextArg.Literal(raw)),
    )
}

private fun formatNs(value: Double): String = String.format(Locale.ROOT, "%.2f", value)

internal fun kernelSuSyscallTimingCopy(observation: KernelSuSyscallTimingObservation): NativeRootDetailRowCopy {
    val value = when {
        observation.detected -> msg(
            NativeRootCopyId.SYSCALL_VALUE_ANOMALY,
            TextArg.Literal(observation.anomalies.toString()),
        )
        observation.state == KernelSuSyscallTimingState.MEASURED && observation.affinityRestored ->
            msg(NativeRootCopyId.SYSCALL_VALUE_BELOW, TextArg.Literal(observation.anomalies.toString()))
        observation.state == KernelSuSyscallTimingState.MEASURED ->
            msg(NativeRootCopyId.SYSCALL_VALUE_INCONCLUSIVE)
        observation.state == KernelSuSyscallTimingState.UNSUPPORTED ->
            msg(NativeRootCopyId.SYSCALL_VALUE_UNSUPPORTED)
        observation.state == KernelSuSyscallTimingState.NOT_REQUESTED ->
            msg(NativeRootCopyId.INITRC_VALUE_NOT_RUN)
        else -> msg(NativeRootCopyId.VALUE_UNAVAILABLE)
    }
    val raw = buildString {
        append("status=${observation.state}; anomalies=${observation.anomalies}/10000; threshold=7000\n")
        append("cpu=${observation.cpu}; bound=${observation.affinityBound}; restored=${observation.affinityRestored}\n")
        append("counterFrequencyHz=${observation.frequencyHz}; unit=CNTVCT ticks\n")
        append("syscallErrors: faccessat=${observation.faccessatFailures}/10000; fchownat=${observation.fchownatFailures}/10000\n")
        if (observation.detail.isNotEmpty()) append(observation.detail)
    }
    val detail = msg(NativeRootCopyId.SYSCALL_DETAIL, TextArg.Literal(raw))
    return NativeRootDetailRowCopy(
        label = msg(NativeRootCopyId.METHOD_ROW_SYSCALL_TIMING),
        value = value,
        detail = detail,
        hiddenCopyText = detail,
    )
}

internal fun srcuTimingCopy(observation: SrcuTimingObservation): NativeRootDetailRowCopy {
    val analysis = observation.analysis
    val value = msg(
        when (observation.collection) {
            SrcuTimingCollection.NOT_REQUESTED -> NativeRootCopyId.SRCU_VALUE_NOT_REQUESTED
            SrcuTimingCollection.UNSUPPORTED_ANDROID -> NativeRootCopyId.SRCU_VALUE_UNSUPPORTED_ANDROID
            SrcuTimingCollection.UNSUPPORTED_KERNEL -> NativeRootCopyId.SRCU_VALUE_UNSUPPORTED_KERNEL
            SrcuTimingCollection.COLLECTED -> when (analysis.verdict) {
                SrcuTimingVerdict.REPEATABLE_DELAY -> NativeRootCopyId.SRCU_VALUE_REPEATABLE
                SrcuTimingVerdict.NOT_OBSERVED -> NativeRootCopyId.SRCU_VALUE_NOT_OBSERVED
                SrcuTimingVerdict.INCONCLUSIVE -> NativeRootCopyId.SRCU_VALUE_INCONCLUSIVE
                SrcuTimingVerdict.NOT_EVALUATED -> NativeRootCopyId.SRCU_VALUE_NOT_EVALUATED
            }
            SrcuTimingCollection.TIMED_OUT -> NativeRootCopyId.SRCU_VALUE_TIMED_OUT
            SrcuTimingCollection.BUSY -> NativeRootCopyId.SRCU_VALUE_BUSY
            SrcuTimingCollection.PERMISSION_TREE_UNAVAILABLE -> NativeRootCopyId.SRCU_VALUE_PERMISSION_TREE
            SrcuTimingCollection.CLEANUP_FAILED -> NativeRootCopyId.SRCU_VALUE_CLEANUP_FAILED
            SrcuTimingCollection.TRIGGER_FAILED -> NativeRootCopyId.SRCU_VALUE_TRIGGER_FAILED
            SrcuTimingCollection.NATIVE_FAILED -> NativeRootCopyId.SRCU_VALUE_NATIVE_FAILED
            SrcuTimingCollection.IPC_FAILED -> NativeRootCopyId.SRCU_VALUE_IPC_FAILED
        },
    )
    val raw = buildString {
        append("kernel=${observation.kernelRelease}; collection=${observation.collection}; cleanup=${observation.cleanupCompleted}\n")
        append("rounds=${observation.rounds.size}; usable=${analysis.usableRounds}; delayed=${analysis.delayedRounds}\n")
        append("p95 ns: idle=${analysis.idleP95Nanos}, stimulated=${analysis.stimulatedP95Nanos}, sequential=${analysis.sequentialP95Nanos}")
        if (observation.failureDetail.isNotEmpty()) append("\n${observation.failureDetail}")
        observation.failedWindow?.let { window ->
            append("\nfailed window=${window.beginNanos}..${window.endNanos} saturated=${window.saturated}")
            window.samples.forEach { sample -> append("\nstage=${sample.stage} errno=${sample.errorNumber}") }
        }
        observation.rounds.forEachIndexed { index, round ->
            listOf(round.idle, round.stimulated, round.sequential).forEachIndexed { arm, window ->
                append("\nround=$index arm=$arm window=${window.beginNanos}..${window.endNanos} saturated=${window.saturated}")
                window.samples.forEach { sample ->
                    append("\nclose=${sample.beginNanos}..${sample.endNanos} ns=${sample.durationNanos} stage=${sample.stage} errno=${sample.errorNumber}")
                }
            }
        }
    }
    val detail = msg(NativeRootCopyId.SRCU_DETAIL, TextArg.Literal(raw))
    return NativeRootDetailRowCopy(
        label = msg(NativeRootCopyId.ROW_SRCU_TIMING),
        value = value,
        detail = detail,
        hiddenCopyText = detail,
    )
}

internal fun kernelSuTimingCopy(observation: KernelSuTimingObservation): NativeRootDetailRowCopy {
    val verdict = observation.verdict
    val value = when (verdict) {
        KernelSuTimingVerdict.REPEATED_PATTERN -> NativeRootCopyId.KSTIMING_VALUE_REPEATED
        KernelSuTimingVerdict.NOT_OBSERVED -> NativeRootCopyId.KSTIMING_VALUE_NOT_OBSERVED
        KernelSuTimingVerdict.NOT_EVALUATED -> if (observation.collection == KernelSuTimingCollection.UNSUPPORTED)
            NativeRootCopyId.KSTIMING_VALUE_UNSUPPORTED else NativeRootCopyId.KSTIMING_VALUE_NOT_RUN
        KernelSuTimingVerdict.INCONCLUSIVE -> when (observation.collection) {
            KernelSuTimingCollection.NONINTERACTIVE -> NativeRootCopyId.KSTIMING_VALUE_NONINTERACTIVE
            KernelSuTimingCollection.CANCELLED -> NativeRootCopyId.KSTIMING_VALUE_CANCELLED
            KernelSuTimingCollection.TIMED_OUT -> NativeRootCopyId.KSTIMING_VALUE_TIMEOUT
            KernelSuTimingCollection.WORKER_DIED -> NativeRootCopyId.KSTIMING_VALUE_WORKER_DIED
            KernelSuTimingCollection.PREFLIGHT_REJECTED -> NativeRootCopyId.KSTIMING_VALUE_PREFLIGHT
            KernelSuTimingCollection.PROTOCOL_ERROR -> NativeRootCopyId.KSTIMING_VALUE_PROTOCOL
            else -> NativeRootCopyId.KSTIMING_VALUE_UNAVAILABLE
        }
    }
    val raw = buildString {
        append("collection=${observation.collection}; verdict=$verdict; cleanup=${observation.cleanupCompleted}\n")
        append("coverageScope=all present CPUs; coverageStable=${observation.coverageStable}\n")
        append("initialCpus=${observation.initialCpus}; finalCpus=${observation.finalCpus}\n")
        append("sampledCpus=${observation.sampledCpus}; completedCpus=${observation.attempts.filter { it.completed }.map { it.requestedCpu }}")
        observation.initialCpus.present.orEmpty().forEachIndexed { index, cpu ->
            val reasons = buildList {
                if (observation.initialCpus.online == null) add("online state unavailable")
                else if (cpu !in observation.initialCpus.online.orEmpty()) add("offline")
                if (observation.initialCpus.allowed == null) add("affinity/cpuset unavailable")
                else if (cpu !in observation.initialCpus.allowed.orEmpty()) add("outside worker affinity/cpuset snapshot")
                if (index >= 16) add("CPU budget limit")
                if (observation.attempts.none { it.requestedCpu == cpu }) add("not sampled")
            }
            if (reasons.isNotEmpty()) append("\ncpu=$cpu; exclusions=$reasons")
        }
        observation.finalCpus?.present.orEmpty().filter { it !in observation.initialCpus.present.orEmpty() }.forEach { cpu ->
            append("\ncpu=$cpu; exclusions=[appeared after initial inventory, not sampled]")
        }
        if (observation.detail.isNotEmpty()) append("\n${observation.detail}")
        observation.attempts.forEach { core ->
            append("\ncpu=${core.requestedCpu}; actual=${core.actualCpu}; status=${core.status}; confirmed=${core.confirmed}")
            append("\npreflight=${core.preflight.status}; bins=${core.preflight.binCount}; minimumTicks=${core.preflight.minimumTicks}")
            core.windows.forEachIndexed { index, window ->
                append("\nwindow=$index; counterFrequencyHz=${window.counterFrequencyHz}; unit=CNTVCT ticks; stable=${window.stable}")
                append("\nbefore=${window.before}; after=${window.after}; workerAllowed=${window.workerAllowed}")
                append("\nsyscallOutcomes=${window.outcomes}")
            }
            core.rounds.forEachIndexed { index, round ->
                append("\nround=$index; distance=${round.distance}; similarity=${round.similarity}; validity=${round.validity}; support=${round.support}; matched=${round.matched}")
            }
        }
    }
    val detail = msg(NativeRootCopyId.KSTIMING_DETAIL, TextArg.Literal(raw))
    return NativeRootDetailRowCopy(
        label = msg(NativeRootCopyId.METHOD_ROW_KSU_TIMING),
        value = msg(value),
        detail = detail,
        hiddenCopyText = detail,
    )
}

internal fun wrapperLeakCopy(observation: KernelSuWrapperLeakObservation): NativeRootDetailRowCopy {
    val matched = observation.verdict == WrapperLeakVerdict.REPEATED_GROWTH
    val value = when {
        matched -> msg(NativeRootCopyId.VALUE_DETECTED)
        observation.collection == WrapperLeakCollection.NOT_REQUESTED -> msg(NativeRootCopyId.WRAPPER_SUMMARY_NOT_EVALUATED)
        observation.collection == WrapperLeakCollection.NO_CANDIDATE -> msg(NativeRootCopyId.WRAPPER_SUMMARY_NO_CANDIDATE)
        observation.collection == WrapperLeakCollection.PERMISSION_LIMITED -> msg(NativeRootCopyId.WRAPPER_SUMMARY_PERMISSION_LIMITED)
        observation.verdict == WrapperLeakVerdict.NO_PATTERN -> msg(NativeRootCopyId.WRAPPER_SUMMARY_NO_PATTERN)
        observation.verdict == WrapperLeakVerdict.INCONCLUSIVE -> msg(NativeRootCopyId.WRAPPER_SUMMARY_INCONCLUSIVE)
        else -> msg(NativeRootCopyId.WRAPPER_SUMMARY_UNAVAILABLE, TextArg.Literal(observation.collection.toString()))
    }
    val raw = buildString {
        append("collection=${observation.collection}; errno=${observation.error}; rounds=${observation.completedRounds}; reopens=${observation.reopens}\n")
        append("Points: baseline, then [idle, direct, reopen, direct] x3, persistence. Values are median/spread.\n")
        append(observation.points.joinToString("; ") { "${it.median}/${it.spread}" })
        if (observation.detail.isNotBlank()) append("\n${observation.detail}")
    }
    val detail = msg(NativeRootCopyId.WRAPPER_DETAIL, TextArg.Literal(raw))
    return NativeRootDetailRowCopy(
        label = msg(NativeRootCopyId.METHOD_ROW_WRAPPER_LEAK),
        value = value,
        detail = detail,
        hiddenCopyText = detail,
    )
}
