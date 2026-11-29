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

package com.eltavine.duckdetector.features.zygisk.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind

enum class SystemPtraceTarget(val label: String) { INIT("init"), ZYGOTE("zygote") }

enum class IsolatedReadprocState { UNKNOWN, PRESENT, MISSING }

enum class SystemPtraceVerdict(val label: String) {
    UNAVAILABLE("Unavailable"),
    UNSUPPORTED("Requires Android 10+"),
    CONTROL_FAILED("Control inconclusive"),
    CALIBRATION_FAILED("Calibration inconclusive"),
    UNSTABLE("Read count changed"),
    AMBIGUOUS("No unique fit"),
    UNTRACED("No ptrace evidence"),
    TRACED("Ptrace evidence detected"),
}

data class SystemPtraceTargetResult(
    val target: SystemPtraceTarget,
    val pid: Int,
    val verdict: SystemPtraceVerdict,
    val reads: List<Long>,
    val threads: Int = 0,
    val tracedThreads: Int = 0,
) {
    val status: DetectorStatus
        get() = when (verdict) {
            SystemPtraceVerdict.TRACED -> DetectorStatus.danger()
            SystemPtraceVerdict.UNTRACED -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        }
}

data class SystemPtraceAnalysis(
    val targets: List<SystemPtraceTargetResult>,
    val base: Long = 0,
    val perThread: Long = 0,
) {
    val detectedCount: Int get() = targets.count { it.verdict == SystemPtraceVerdict.TRACED }
    val reducedCoverage: Boolean get() = targets.any {
        it.verdict != SystemPtraceVerdict.TRACED && it.verdict != SystemPtraceVerdict.UNTRACED
    }
}

/** Counts are from reaped crash_dump children, after removing the first snapshot's own read */
data class SystemPtraceObservation(
    val requested: Boolean = false,
    val api: Int = 0,
    val collected: Boolean = false,
    val zygotePid: Int = -1,
    val readproc: IsolatedReadprocState = IsolatedReadprocState.UNKNOWN,
    val calibrationConfirmed: Boolean = false,
    val calibrationThreads: Int = 0,
    val calibrationReads: Long = -1,
    val baseline: List<Long> = emptyList(),
    val tracedControl: List<Long> = emptyList(),
    val initReads: List<Long> = emptyList(),
    val zygoteReads: List<Long> = emptyList(),
    val error: String = "",
) {
    val analysis: SystemPtraceAnalysis get() = analyzeSystemPtrace(this)
}

private fun analyzeSystemPtrace(sample: SystemPtraceObservation): SystemPtraceAnalysis {
    fun unavailable(verdict: SystemPtraceVerdict) = SystemPtraceAnalysis(listOf(
        SystemPtraceTargetResult(SystemPtraceTarget.INIT, 1, verdict, sample.initReads),
        SystemPtraceTargetResult(SystemPtraceTarget.ZYGOTE, sample.zygotePid, verdict, sample.zygoteReads),
    ))
    if (sample.api in 1..28) return unavailable(SystemPtraceVerdict.UNSUPPORTED)
    if (!sample.collected || sample.readproc != IsolatedReadprocState.PRESENT) {
        return unavailable(SystemPtraceVerdict.UNAVAILABLE)
    }
    if (sample.baseline.size != 2 || sample.tracedControl.size != 2) {
        return unavailable(SystemPtraceVerdict.CONTROL_FAILED)
    }
    val base = sample.baseline.first()
    if (base <= 0 || sample.baseline.any { it != base } ||
        sample.tracedControl.any { it < 0 || it - base != 2L }) {
        return unavailable(SystemPtraceVerdict.CONTROL_FAILED)
    }
    val extraThreads = sample.calibrationThreads - 1
    val extraReads = sample.calibrationReads - base
    if (!sample.calibrationConfirmed || extraThreads <= 0 || extraReads <= 0 || extraReads % extraThreads != 0L) {
        return unavailable(SystemPtraceVerdict.CALIBRATION_FAILED)
    }
    val perThread = extraReads / extraThreads
    return SystemPtraceAnalysis(
        targets = listOf(
            classify(SystemPtraceTarget.INIT, 1, sample.initReads, base, perThread),
            classify(SystemPtraceTarget.ZYGOTE, sample.zygotePid, sample.zygoteReads, base, perThread),
        ),
        base = base,
        perThread = perThread,
    )
}

private fun classify(
    target: SystemPtraceTarget, pid: Int, reads: List<Long>, base: Long, perThread: Long,
): SystemPtraceTargetResult {
    fun result(verdict: SystemPtraceVerdict, threads: Int = 0, traced: Int = 0) =
        SystemPtraceTargetResult(target, pid, verdict, reads, threads, traced)
    if (pid <= 0 || reads.size != 2 || reads.any { it < 0 }) return result(SystemPtraceVerdict.UNAVAILABLE)
    if (reads[0] != reads[1]) return result(SystemPtraceVerdict.UNSTABLE)
    val excess = reads[0] - base
    if (excess < 0) return result(SystemPtraceVerdict.AMBIGUOUS)
    val maxThreads = excess / perThread + 1
    // Reject large counts instead of hiding a second solution above the search limit
    if (maxThreads > 64) return result(SystemPtraceVerdict.AMBIGUOUS)
    var match: SystemPtraceTargetResult? = null
    for (threads in 1..maxThreads.toInt()) {
        val remainder = excess - perThread * (threads - 1)
        if (remainder % 2 != 0L || remainder / 2 > threads) continue
        if (match != null) return result(SystemPtraceVerdict.AMBIGUOUS)
        val traced = (remainder / 2).toInt()
        match = result(if (traced > 0) SystemPtraceVerdict.TRACED else SystemPtraceVerdict.UNTRACED, threads, traced)
    }
    return match ?: result(SystemPtraceVerdict.AMBIGUOUS)
}
