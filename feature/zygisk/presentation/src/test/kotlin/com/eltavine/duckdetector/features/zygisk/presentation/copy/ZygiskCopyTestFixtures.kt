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

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.features.zygisk.domain.IsolatedReadprocState
import com.eltavine.duckdetector.features.zygisk.domain.StartupIoState
import com.eltavine.duckdetector.features.zygisk.domain.StartupPair
import com.eltavine.duckdetector.features.zygisk.domain.StartupReading
import com.eltavine.duckdetector.features.zygisk.domain.StartupReference
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceObservation
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceVerdict
import com.eltavine.duckdetector.features.zygisk.domain.WriteControl
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskProviderObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReferenceKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignal
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalGroup
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupIo

internal fun testReport(
    stage: ZygiskStage = ZygiskStage.READY,
    fdTrapAvailable: Boolean = true,
    fdTrapDetected: Boolean = false,
    nativeAvailable: Boolean = true,
    heapAvailable: Boolean = true,
    nativeStrongHitCount: Int = 0,
    heuristicHitCount: Int = 0,
    tracerPid: Int = 1,
    signals: List<ZygiskSignal> = emptyList(),
    methods: List<ZygiskMethodResult> = emptyList(),
    references: List<String> = listOf("raw reference"),
    referenceKinds: List<ZygiskReferenceKind> = emptyList(),
    errorMessage: String? = null,
    atexit: ZygiskAtexitObservation = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED),
    pthread: ZygiskPthreadKeyObservation = ZygiskPthreadKeyObservation(state = ZygiskPthreadKeyState.COLLECTED),
    ptrace: SystemPtraceObservation = SystemPtraceObservation(),
    simd: ZygiskSimdStackObservation = ZygiskSimdStackObservation(state = ZygiskSimdStackState.COLLECTED),
    provider: ZygiskProviderObservation = ZygiskProviderObservation(),
    startup: ZygiskStartupIo? = null,
) = ZygiskReport(
    stage = stage,
    fdTrapAvailable = fdTrapAvailable,
    fdTrapDetected = fdTrapDetected,
    nativeAvailable = nativeAvailable,
    heapAvailable = heapAvailable,
    nativeStrongHitCount = nativeStrongHitCount,
    heuristicHitCount = heuristicHitCount,
    tracerPid = tracerPid,
    signals = signals,
    methods = methods,
    references = references,
    errorMessage = errorMessage,
    atexitTable = atexit,
    pthreadKeyTable = pthread,
    systemPtrace = ptrace,
    simdStack = simd,
    provider = provider,
    startupIo = startup,
    referenceKinds = referenceKinds,
)

internal fun testSignal(
    semantic: ZygiskSignalSemantic = ZygiskSignalSemantic.Raw,
    group: ZygiskSignalGroup = ZygiskSignalGroup.FD,
    severity: ZygiskSignalSeverity = ZygiskSignalSeverity.WARNING,
    detail: String = "raw signal detail",
    label: String = "raw label",
    value: String = "raw value",
    direct: Boolean = false,
) = ZygiskSignal("id", label, value, group, severity, detail, direct, false, semantic)

internal fun testMethod(
    method: ZygiskMethod,
    semantic: ZygiskMethodSemantic,
    outcome: ZygiskMethodOutcome = ZygiskMethodOutcome.SUPPORT,
    summary: String = "raw method summary",
    detail: String = "raw method detail",
) = ZygiskMethodResult(method, summary, outcome, detail, semantic)

internal fun testPtrace(verdict: SystemPtraceVerdict): SystemPtraceObservation {
    var observation = SystemPtraceObservation(
        requested = true,
        api = 34,
        collected = true,
        zygotePid = 321,
        readproc = IsolatedReadprocState.PRESENT,
        calibrationConfirmed = true,
        calibrationThreads = 2,
        calibrationReads = 104,
        baseline = listOf(100, 100),
        tracedControl = listOf(102, 102),
        initReads = listOf(100, 100),
        zygoteReads = listOf(100, 100),
        error = "raw collection detail",
    )
    observation = when (verdict) {
        SystemPtraceVerdict.UNAVAILABLE -> observation.copy(collected = false)
        SystemPtraceVerdict.UNSUPPORTED -> observation.copy(api = 28)
        SystemPtraceVerdict.CONTROL_FAILED -> observation.copy(baseline = emptyList())
        SystemPtraceVerdict.CALIBRATION_FAILED -> observation.copy(calibrationConfirmed = false)
        SystemPtraceVerdict.UNTRACED -> observation
        SystemPtraceVerdict.TRACED -> observation.copy(initReads = listOf(102, 102))
        SystemPtraceVerdict.UNSTABLE -> observation.copy(initReads = listOf(100, 102))
        SystemPtraceVerdict.AMBIGUOUS -> observation.copy(initReads = listOf(101, 101))
    }
    check(observation.analysis.targets.first().verdict == verdict) {
        "Fixture produced ${observation.analysis.targets.first().verdict} for $verdict"
    }
    return observation
}

internal fun testStartupIo(state: StartupIoState): ZygiskStartupIo {
    val reference = StartupReference(
        name = "raw reference name",
        ordinary = controlWrites(),
        isolated = controlWrites(),
    )
    val io = when (state) {
        StartupIoState.UNSUPPORTED -> ZygiskStartupIo(emptyList(), supported = false)
        StartupIoState.UNAVAILABLE -> ZygiskStartupIo(emptyList())
        StartupIoState.UNCALIBRATED -> ZygiskStartupIo(
            List(3) { pair(reading(writes = 1, residual = 0), reading(writes = 1, residual = 0)) },
        )
        StartupIoState.INCONCLUSIVE -> ZygiskStartupIo(
            listOf(
                pair(reading(nameBytes = 10), reading(nameBytes = 10, residual = 20, writes = 16)),
                pair(reading(nameBytes = 11), reading(nameBytes = 12, residual = 22, writes = 17)),
                pair(reading(nameBytes = 12), reading(nameBytes = 14, residual = 24, writes = 18)),
            ),
            reference = reference,
        )
        StartupIoState.NO_MATCH -> ZygiskStartupIo(
            listOf(
                pair(reading(writes = 12), reading(nameBytes = 10, residual = 20, writes = 12)),
                pair(reading(writes = 12), reading(nameBytes = 12, residual = 20, writes = 12)),
                pair(reading(writes = 12), reading(nameBytes = 14, residual = 20, writes = 12)),
            ),
            reference = reference,
        )
        StartupIoState.NAME_RESPONSE -> ZygiskStartupIo(
            listOf(
                pair(reading(writes = 15), reading(nameBytes = 10, residual = 20, writes = 16)),
                pair(reading(writes = 15), reading(nameBytes = 12, residual = 22, writes = 17)),
                pair(reading(writes = 15), reading(nameBytes = 14, residual = 24, writes = 18)),
            ),
            reference = reference,
        )
        StartupIoState.SHORT_WRITES -> ZygiskStartupIo(
            listOf(
                pair(reading(writes = 15), reading(nameBytes = 10, residual = 0, writes = 16)),
                pair(reading(writes = 15), reading(nameBytes = 12, residual = 0, writes = 17)),
                pair(reading(writes = 15), reading(nameBytes = 14, residual = 0, writes = 18)),
            ),
            reference = reference,
        )
    }
    check(io.state == state) { "Fixture produced ${io.state} for $state" }
    return io
}

private fun controlWrites(): List<WriteControl> = (10L..13L).map { WriteControl(it, 8 * it + 20) }

private fun reading(
    writes: Long = 12,
    residual: Long = 20,
    nameBytes: Int = 10,
): StartupReading = StartupReading(5, writes, 8 * writes + residual, nameBytes)

private fun pair(ordinary: StartupReading, isolated: StartupReading) = StartupPair(ordinary, isolated)
