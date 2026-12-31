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

enum class ZygiskStage {
    LOADING,
    READY,
    FAILED,
}

enum class ZygiskSignalGroup {
    CROSS_PROCESS,
    RUNTIME,
    LINKER,
    MAPS,
    HEAP,
    THREADS,
    FD,
}

enum class ZygiskSignalSeverity(
    val label: String,
) {
    DANGER("Danger"),
    WARNING("Review"),
}

enum class ZygiskMethodOutcome {
    CLEAN,
    WARNING,
    DETECTED,
    SUPPORT,
}

data class ZygiskSignal(
    val id: String,
    val label: String,
    val value: String,
    val group: ZygiskSignalGroup,
    val severity: ZygiskSignalSeverity,
    val detail: String,
    val direct: Boolean,
    val detailMonospace: Boolean = false,
    val copySemantic: ZygiskSignalSemantic = ZygiskSignalSemantic.Raw,
)

/** The methods a Zygisk scan reports, in report order; [label] is the key each method is listed under. */
enum class ZygiskMethod(val label: String) {
    CROSS_PROCESS_FD_TRAP("Cross-process FD trap"),
    NATIVE_SNAPSHOT("Native snapshot"),
    LINKER_AND_NAMESPACE("Linker and namespace"),
    MAPS_AND_SMAPS("Maps and smaps"),
    THREADS_AND_FDS("Threads and FDs"),
    SOLIST_ATEXIT_HEAP("Solist, atexit, heap"),
    ATEXIT_HANDLERS("Exit-handler table"),
    PTHREAD_KEY_DESTRUCTORS("Thread-key table"),
    SIMD_STACK_RESIDUE("Initial-stack SIMD residue"),
    STARTUP_READ_DIFF("Startup read I/O self-calibration"),
    STARTUP_PROCFS_TIMING("Startup procfs metadata timing"),
    PROVIDER_STARTUP_IO("Zygisk startup I/O"),
    PROVIDER_CONFIGURATION("Zygisk provider configuration"),
}

data class ZygiskMethodResult(
    val method: ZygiskMethod,
    val summary: String,
    val outcome: ZygiskMethodOutcome,
    val detail: String,
    val copySemantic: ZygiskMethodSemantic = ZygiskMethodSemantic.Raw,
) {
    val label: String
        get() = method.label
}

data class ZygiskReport(
    val stage: ZygiskStage,
    val fdTrapAvailable: Boolean,
    val fdTrapDetected: Boolean,
    val nativeAvailable: Boolean,
    val heapAvailable: Boolean,
    val nativeStrongHitCount: Int,
    val heuristicHitCount: Int,
    val tracerPid: Int,
    val signals: List<ZygiskSignal>,
    val methods: List<ZygiskMethodResult>,
    val references: List<String>,
    val errorMessage: String? = null,
    val atexitTable: ZygiskAtexitObservation = ZygiskAtexitObservation(),
    val pthreadKeyTable: ZygiskPthreadKeyObservation = ZygiskPthreadKeyObservation(),
    val systemPtrace: SystemPtraceObservation = SystemPtraceObservation(),
    val simdStack: ZygiskSimdStackObservation = ZygiskSimdStackObservation(),
    val provider: ZygiskProviderObservation = ZygiskProviderObservation(),
    val startupIo: ZygiskStartupIo? = null,
    val startupReadDiff: ZygiskStartupReadObservation = ZygiskStartupReadObservation(),
    val referenceKinds: List<ZygiskReferenceKind> = emptyList(),
) {
    val strongHitCount: Int
        get() = nativeStrongHitCount + systemPtrace.analysis.detectedCount +
            (if (fdTrapDetected) 1 else 0) +
            (if (startupReadDiff.strongDetected) 1 else 0)

    val effectiveHeuristicHitCount: Int
        get() = maxOf(
            heuristicHitCount,
            // Specialization I/O can have the same cause as other runtime residue.
            if (startupIo?.hasEvidence == true || startupReadDiff.warningDetected) 1 else 0,
            if (simdStack.hasEvidence) 1 else 0,
            (if (atexitTable.hasEvidence) 1 else 0) + (if (pthreadKeyTable.hasEvidence) 1 else 0),
        )

    val dangerSignalCount: Int
        get() = signals.count { it.severity == ZygiskSignalSeverity.DANGER } + systemPtrace.analysis.detectedCount

    val warningSignalCount: Int
        get() = signals.count { it.severity == ZygiskSignalSeverity.WARNING }

    val directSignalCount: Int
        get() = signals.count { it.direct } + systemPtrace.analysis.detectedCount

    val providerCoverageLimited: Boolean
        get() = provider.limited || startupIo?.limited == true ||
            (provider.hasEvidence && startupIo?.hasEvidence != true)

    val supportOnly: Boolean
        get() = stage == ZygiskStage.READY &&
                strongHitCount == 0 &&
                effectiveHeuristicHitCount == 0 &&
                (providerCoverageLimited || !fdTrapAvailable || !nativeAvailable || tracerPid < 0 ||
                    simdStack.state != ZygiskSimdStackState.COLLECTED ||
                    atexitTable.state != ZygiskAtexitState.COLLECTED ||
                    pthreadKeyTable.state != ZygiskPthreadKeyState.COLLECTED ||
                    startupReadDiff.reducedCoverage ||
                    (systemPtrace.requested && systemPtrace.analysis.reducedCoverage))

    val fullyClean: Boolean
        get() = stage == ZygiskStage.READY &&
                strongHitCount == 0 &&
                effectiveHeuristicHitCount == 0 &&
                simdStack.state == ZygiskSimdStackState.COLLECTED &&
                fdTrapAvailable &&
                !providerCoverageLimited &&
                nativeAvailable &&
                tracerPid >= 0 &&
                atexitTable.state == ZygiskAtexitState.COLLECTED &&
                pthreadKeyTable.state == ZygiskPthreadKeyState.COLLECTED &&
                !startupReadDiff.reducedCoverage &&
                (!systemPtrace.requested || !systemPtrace.analysis.reducedCoverage)

    companion object {
        fun loading(): ZygiskReport {
            return ZygiskReport(
                stage = ZygiskStage.LOADING,
                fdTrapAvailable = false,
                fdTrapDetected = false,
                nativeAvailable = false,
                heapAvailable = false,
                nativeStrongHitCount = 0,
                heuristicHitCount = 0,
                tracerPid = 0,
                signals = emptyList(),
                methods = emptyList(),
                references = defaultReferences(),
            )
        }

        fun failed(message: String): ZygiskReport {
            return loading().copy(
                stage = ZygiskStage.FAILED,
                errorMessage = message,
            )
        }

        fun defaultReferences(): List<String> {
            return listOf(
                "Cross-process FD trap looks for deleted-path descriptors that should survive clean specialization but may be silently closed by Zygisk-style FD sanitization.",
                "System ptrace I/O checks use a plain isolated service to compare init and the app's parent zygote against local controls. A traced fit does not identify an injection framework.",
                "Native runtime probes correlate NeoZygisk TMP_PATH leakage, linker ownership, restricted-path loading, /proc maps and smaps drift, suspicious thread or fd residue, and heap entropy.",
                "Read this card together with Mount and Memory because those cards can still show corroborating Zygisk-facing traces even when this process keeps only partial residue.",
            )
        }
    }
}
