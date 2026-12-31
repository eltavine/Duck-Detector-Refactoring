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

package com.eltavine.duckdetector.features.zygisk.data.repository

import android.content.Context
import android.os.SystemClock
import com.eltavine.duckdetector.capability.selinuxpolicy.data.SelinuxContextValidityCarrierManager
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.platform.ProcessDebuggerStateProbe
import com.eltavine.duckdetector.features.zygisk.data.fdtrap.ZygiskFdTrapDetectionResult
import com.eltavine.duckdetector.features.zygisk.data.fdtrap.ZygiskFdTrapManager
import com.eltavine.duckdetector.features.zygisk.data.fdtrap.ZygiskFdTrapNativeBridge
import com.eltavine.duckdetector.features.zygisk.data.native.ZygiskNativeBridge
import com.eltavine.duckdetector.features.zygisk.data.native.ZygiskNativeSnapshot
import com.eltavine.duckdetector.features.zygisk.data.native.ZygiskNativeTrace
import com.eltavine.duckdetector.features.zygisk.data.ptraceio.SystemPtraceProbe
import com.eltavine.duckdetector.features.zygisk.data.startup.ZygiskStartupReadProbe
import com.eltavine.duckdetector.features.zygisk.data.startup.collectStartupIo
import com.eltavine.duckdetector.features.zygisk.data.startup.methodResult
import com.eltavine.duckdetector.features.zygisk.data.startup.procfsMethod
import com.eltavine.duckdetector.features.zygisk.data.startup.signalOrNull
import com.eltavine.duckdetector.features.zygisk.domain.SystemPtraceObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupIo
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskProviderObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignal
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalGroup
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapSignalMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapDetailKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReferenceKind
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSemantic
import java.io.File
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class ZygiskRepository(
    context: Context,
    private val nativeBridge: ZygiskNativeBridge = ZygiskNativeBridge(),
    private val fdTrapManager: ZygiskFdTrapManager = ZygiskFdTrapManager(),
    private val systemPtraceProbe: SystemPtraceProbe = SystemPtraceProbe(context.applicationContext),
) : DetectorScanner<ZygiskReport> {

    private val appContext = context.applicationContext
    private val policyCarrier = SelinuxContextValidityCarrierManager(appContext)
    private val startupReadProbe = ZygiskStartupReadProbe(appContext)

    override suspend fun scan(): ZygiskReport = withContext(Dispatchers.IO) {
        runCatching {
            val snapshot = nativeBridge.collectSnapshot()
            val fdTrap = if (shouldSkipFdTrap()) {
                ZygiskFdTrapDetectionResult.fromResultCode(
                    resultCode = ZygiskFdTrapNativeBridge.RESULT_SKIPPED,
                    detail = "FD trap was skipped because the app process is running under a debugger or Android Studio startup agent, which distorts specialization behavior and has been unstable on this device.",
                    detailKind = ZygiskFdTrapDetailKind.SKIPPED_DEBUGGER,
                )
            } else {
                withContext(Dispatchers.IO) { fdTrapManager.detect(appContext) }
            }
            buildReport(
                fdTrap = fdTrap,
                snapshot = snapshot,
                systemPtrace = systemPtraceProbe.collect(),
                startupIo = collectStartupIo(appContext),
                startupReadDiff = startupReadProbe.collect(),
                provider = providerObservation(snapshot.zygiskBridge) {
                    policyCarrier.collectSnapshot(ScanEpoch.current(SystemClock::elapsedRealtimeNanos))
                },
            )
        }.getOrElse { throwable ->
            if (throwable is CancellationException) throw throwable
            ZygiskReport.failed(throwable.message ?: "Zygisk scan failed.")
        }
    }

    private fun buildReport(
        fdTrap: ZygiskFdTrapDetectionResult,
        snapshot: ZygiskNativeSnapshot,
        systemPtrace: SystemPtraceObservation,
        provider: ZygiskProviderObservation,
        startupIo: ZygiskStartupIo,
        startupReadDiff: ZygiskStartupReadObservation,
    ): ZygiskReport {
        val startupMethod = startupIo.method(provider)
        val signals = buildSignals(fdTrap, snapshot) +
            listOfNotNull(startupReadDiff.signalOrNull(), startupMethod.startupSignal())
        return ZygiskReport(
            stage = ZygiskStage.READY,
            fdTrapAvailable = fdTrap.available,
            fdTrapDetected = fdTrap.detected,
            nativeAvailable = snapshot.available,
            simdStack = snapshot.simdStack,
            atexitTable = snapshot.atexitTable,
            pthreadKeyTable = snapshot.pthreadKeyTable,
            systemPtrace = systemPtrace,
            provider = provider,
            startupIo = startupIo,
            startupReadDiff = startupReadDiff,
            heapAvailable = snapshot.heapAvailable,
            nativeStrongHitCount = snapshot.strongHitCount,
            heuristicHitCount = snapshot.heuristicHitCount,
            tracerPid = snapshot.tracerPid,
            signals = signals.sortedWith(
                compareBy<ZygiskSignal> { severityPriority(it.severity) }
                    .thenBy { if (it.direct) 0 else 1 }
                    .thenBy { groupPriority(it.group) }
                    .thenBy { it.label },
            ),
            methods = buildZygiskMethods(fdTrap, snapshot) + startupReadDiff.methodResult() +
                startupReadDiff.procfsMethod() + startupMethod + provider.method(),
            references = ZygiskReport.defaultReferences(),
            referenceKinds = ZygiskReferenceKind.entries,
        )
    }

    private fun buildSignals(
        fdTrap: ZygiskFdTrapDetectionResult,
        snapshot: ZygiskNativeSnapshot,
    ): List<ZygiskSignal> {
        val rows = mutableListOf<ZygiskSignal>()
        if (fdTrap.detected) {
            rows += ZygiskSignal(
                id = "zygisk_fd_trap",
                label = "FD trap",
                value = fdTrap.methodName,
                group = ZygiskSignalGroup.CROSS_PROCESS,
                severity = ZygiskSignalSeverity.DANGER,
                detail = fdTrap.detail,
                direct = true,
                detailMonospace = fdTrap.detail.shouldUseMonospace(),
                copySemantic = ZygiskSignalSemantic.FdTrap(
                    method = fdTrap.signalMethod(),
                    detailKind = fdTrap.detailKind,
                    detailParameter = fdTrap.detailParameter,
                ),
            )
        }
        rows += snapshot.traces.mapIndexed { index, trace ->
            ZygiskSignal(
                id = "zygisk_trace_$index",
                label = trace.label,
                value = trace.severity.toSignalValue(),
                group = trace.group.toSignalGroup(),
                severity = trace.severity.toSignalSeverity(),
                detail = trace.detail,
                direct = trace.isDirectRuntimeSignal(),
                detailMonospace = trace.detail.shouldUseMonospace(),
                copySemantic = ZygiskSignalSemantic.NativeTrace(trace.kind),
            )
        }
        if (snapshot.simdStack.hasEvidence) {
            rows += ZygiskSignal(
                id = "zygisk_simd_stack_residue",
                label = "Saved SIMD descriptor residue",
                value = "Review",
                group = ZygiskSignalGroup.RUNTIME,
                severity = ZygiskSignalSeverity.WARNING,
                detail = "An early saved SIMD lane contains a JNI-like descriptor fragment. " +
                    "Failed JNI signature trials can leave this residue; legitimate native code " +
                    "can also produce it. This does not establish root or identify a framework.",
                direct = false,
                copySemantic = ZygiskSignalSemantic.SimdResidue,
            )
        }
        return rows
    }

    private fun String.toSignalGroup(): ZygiskSignalGroup {
        return when (uppercase()) {
            "CROSS_PROCESS" -> ZygiskSignalGroup.CROSS_PROCESS
            "RUNTIME" -> ZygiskSignalGroup.RUNTIME
            "LINKER" -> ZygiskSignalGroup.LINKER
            "HEAP" -> ZygiskSignalGroup.HEAP
            "THREADS" -> ZygiskSignalGroup.THREADS
            "FD" -> ZygiskSignalGroup.FD
            else -> ZygiskSignalGroup.MAPS
        }
    }

    private fun String.toSignalSeverity(): ZygiskSignalSeverity {
        return when (uppercase()) {
            "DANGER" -> ZygiskSignalSeverity.DANGER
            else -> ZygiskSignalSeverity.WARNING
        }
    }

    private fun String.toSignalValue(): String {
        return when (uppercase()) {
            "DANGER" -> "Danger"
            else -> "Review"
        }
    }

    private fun ZygiskFdTrapDetectionResult.signalMethod(): ZygiskFdTrapSignalMethod = when (methodName) {
        "EBADF" -> ZygiskFdTrapSignalMethod.EBADF
        "Corruption" -> ZygiskFdTrapSignalMethod.CORRUPTION
        "Procfs anomaly" -> ZygiskFdTrapSignalMethod.PROCFS_ANOMALY
        else -> ZygiskFdTrapSignalMethod.EBADF
    }

    private fun ZygiskNativeTrace.isDirectRuntimeSignal(): Boolean {
        return label in DIRECT_RUNTIME_LABELS
    }

    private fun String.shouldUseMonospace(): Boolean {
        return contains("0x") ||
                contains("/proc/") ||
                contains("/data/") ||
                contains("/system/") ||
                contains(".so") ||
                contains("memfd:") ||
                contains("(deleted)")
    }

    private fun severityPriority(
        severity: ZygiskSignalSeverity,
    ): Int {
        return when (severity) {
            ZygiskSignalSeverity.DANGER -> 0
            ZygiskSignalSeverity.WARNING -> 1
        }
    }

    private fun groupPriority(
        group: ZygiskSignalGroup,
    ): Int {
        return when (group) {
            ZygiskSignalGroup.CROSS_PROCESS -> 0
            ZygiskSignalGroup.RUNTIME -> 1
            ZygiskSignalGroup.LINKER -> 2
            ZygiskSignalGroup.MAPS -> 3
            ZygiskSignalGroup.HEAP -> 4
            ZygiskSignalGroup.THREADS -> 5
            ZygiskSignalGroup.FD -> 6
        }
    }

    companion object {
        private val DIRECT_RUNTIME_LABELS = setOf(
            "FD trap",
            "TracerPid",
            "Namespace bypass",
            "Linker hook",
            "NeoZygisk environment marker",
            "NeoZygisk directory",
            "NyaZygisk directory",
            "KazeZygisk directory",
        )
    }

    private fun shouldSkipFdTrap(): Boolean {
        val debugger = ProcessDebuggerStateProbe.collect()
        if (debugger.connected || debugger.waiting) {
            return true
        }
        return runCatching {
            File("/proc/self/maps").useLines { lines ->
                lines.any { line ->
                    line.contains("startup_agents") ||
                            line.contains(".studio/instruments") ||
                            line.contains("agent.so")
                }
            }
        }.getOrDefault(false)
    }
}
