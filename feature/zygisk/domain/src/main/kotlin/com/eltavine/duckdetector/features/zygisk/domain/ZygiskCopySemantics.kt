/* SPDX-License-Identifier: Apache-2.0 */
package com.eltavine.duckdetector.features.zygisk.domain

/** Reference rows that the card renders; canonical reference text remains unchanged. */
enum class ZygiskReferenceKind {
    FD_TRAP,
    SYSTEM_PTRACE_IO,
    NATIVE_CORRELATION,
    CROSS_CARD,
}

/** Controlled labels emitted by the native probe. */
enum class ZygiskNativeTraceKind {
    ANONYMOUS_EXIT_HANDLER_CALLBACK,
    EXIT_HANDLER_GAP_NEAR_SYSTEM_RUNTIME,
    EXIT_HANDLER_METADATA_DRIFT,
    UNMAPPED_EXIT_HANDLER_CALLBACK,
    ATEXIT_RUNTIME_DRIFT,
    NEOZYGISK_DIRECTORY,
    NYAZYGISK_DIRECTORY,
    KAZEZYGISK_DIRECTORY,
    NEOZYGISK_ENVIRONMENT_MARKER,
    SUSPICIOUS_FD_TARGET,
    HEAP_ENTROPY,
    LINKER_HOOK,
    NAMESPACE_BYPASS,
    DANGLING_ACTIVE_PTHREAD_KEY_DESTRUCTOR,
    STALE_PTHREAD_KEY_DESTRUCTOR,
    ANONYMOUS_PTHREAD_KEY_DESTRUCTOR,
    DIRTY_SYSTEM_CODE_PAGES,
    SOLIST_EMPTY_PATH_DRIFT,
    MODULE_VISIBILITY_DRIFT,
    LINKER_COUNTER_DRIFT,
    LINKER_BLOCK_ALLOCATOR_DRIFT,
    TRACER_PID,
    SUSPICIOUS_THREAD,
    JIT_CACHE_DRIFT,
    EXECUTABLE_MAP_DRIFT,
    UNKNOWN,
    ;

    companion object {
        private val labels: Map<String, ZygiskNativeTraceKind> = mapOf(
            "Anonymous exit-handler callback" to ANONYMOUS_EXIT_HANDLER_CALLBACK,
            "Exit-handler gap near system runtime" to EXIT_HANDLER_GAP_NEAR_SYSTEM_RUNTIME,
            "Exit-handler metadata drift" to EXIT_HANDLER_METADATA_DRIFT,
            "Unmapped exit-handler callback" to UNMAPPED_EXIT_HANDLER_CALLBACK,
            "Atexit runtime drift" to ATEXIT_RUNTIME_DRIFT,
            "NeoZygisk directory" to NEOZYGISK_DIRECTORY,
            "NyaZygisk directory" to NYAZYGISK_DIRECTORY,
            "KazeZygisk directory" to KAZEZYGISK_DIRECTORY,
            "NeoZygisk environment marker" to NEOZYGISK_ENVIRONMENT_MARKER,
            "Suspicious fd target" to SUSPICIOUS_FD_TARGET,
            "Heap entropy" to HEAP_ENTROPY,
            "Linker hook" to LINKER_HOOK,
            "Namespace bypass" to NAMESPACE_BYPASS,
            "Dangling active pthread_key destructor" to DANGLING_ACTIVE_PTHREAD_KEY_DESTRUCTOR,
            "Stale pthread_key destructor" to STALE_PTHREAD_KEY_DESTRUCTOR,
            "Anonymous pthread_key destructor" to ANONYMOUS_PTHREAD_KEY_DESTRUCTOR,
            "Dirty system code pages" to DIRTY_SYSTEM_CODE_PAGES,
            "SoList empty-path drift" to SOLIST_EMPTY_PATH_DRIFT,
            "Module visibility drift" to MODULE_VISIBILITY_DRIFT,
            "Linker counter drift" to LINKER_COUNTER_DRIFT,
            "Linker block allocator drift" to LINKER_BLOCK_ALLOCATOR_DRIFT,
            "TracerPid" to TRACER_PID,
            "Suspicious thread" to SUSPICIOUS_THREAD,
            "JIT cache drift" to JIT_CACHE_DRIFT,
            "Executable map drift" to EXECUTABLE_MAP_DRIFT,
        )

        fun fromLabel(label: String): ZygiskNativeTraceKind = labels[label] ?: UNKNOWN
    }
}

enum class ZygiskFdTrapSignalMethod {
    EBADF,
    CORRUPTION,
    PROCFS_ANOMALY,
}

sealed interface ZygiskSignalSemantic {
    data object Raw : ZygiskSignalSemantic
    data class FdTrap(
        val method: ZygiskFdTrapSignalMethod,
        val detailKind: ZygiskFdTrapDetailKind = ZygiskFdTrapDetailKind.RAW,
        val detailParameter: String = "",
    ) : ZygiskSignalSemantic
    data class NativeTrace(val kind: ZygiskNativeTraceKind) : ZygiskSignalSemantic
    data object SimdResidue : ZygiskSignalSemantic
    data class StartupIo(val state: StartupIoState, val candidate: ProviderFamily?) : ZygiskSignalSemantic
}

/** Semantic summary families; each maps to a fixed copy key in presentation. */
enum class ZygiskMethodSummaryKey {
    CLEAN,
    UNAVAILABLE,
    SIGNALS_CAPTURED,
    BYPASSED,
    ANOMALIES,
    RESIDUE,
    PARTIAL_COVERAGE,
    RESIDUE_OBSERVED,
    DRIFT,
    DESCRIPTOR_RESIDUE_OBSERVED,
    FD_CLOSED_DURING_SPECIALIZATION,
    FD_TRAP_SIGNATURE_MISMATCH,
    FD_DESCRIPTOR_STATE_DRIFT,
    FD_SERVICE_BIND_FAILED,
    FD_SERVICE_TIMEOUT,
    FD_NATIVE_HELPER_UNAVAILABLE,
    FD_SKIPPED,
    NOT_COLLECTED,
    EVALUATED,
    UNSUPPORTED,
    PERMISSION_LIMITED,
    BUSY,
    INVALID_LAYOUT,
    PARTIALLY_EVALUATED,
    ANCHOR_UNAVAILABLE,
    LOCATOR_NOT_OBSERVED,
    COLLECTED,
    UNCALIBRATED,
    INCONCLUSIVE,
    NO_MATCH,
    NAME_RESPONSE,
    SHORT_WRITES,
    NOT_REQUESTED,
    LIMITED_COVERAGE,
}

enum class ZygiskSolistAccountingState {
    NOT_EVALUATED,
    EVALUATED,
    PARTIAL,
    UNAVAILABLE,
}

data class ZygiskSolistAccountingSemantic(
    val state: ZygiskSolistAccountingState,
    val countersEvaluated: Boolean,
    val allocatorEvaluated: Boolean,
    val dlpiAdds: Long,
    val dlpiSubs: Long,
    val observedEntries: Int,
    val matchedBlocks: Int,
    val unfilledHoles: Long,
    val reclaimedBlocks: Long,
    val reason: String,
)

/** Typed inputs for method copy. [Raw] preserves legacy/custom method results without parsing text. */
sealed interface ZygiskMethodSemantic {
    data object Raw : ZygiskMethodSemantic
    data class FdTrap(
        val summaryKey: ZygiskMethodSummaryKey,
        val detail: String?,
        val detailKind: ZygiskFdTrapDetailKind = ZygiskFdTrapDetailKind.RAW,
        val detailParameter: String = "",
    ) : ZygiskMethodSemantic
    data class NativeSnapshot(val summaryKey: ZygiskMethodSummaryKey) : ZygiskMethodSemantic
    data class LinkerNamespace(val summaryKey: ZygiskMethodSummaryKey) : ZygiskMethodSemantic
    data class MapsSmaps(val summaryKey: ZygiskMethodSummaryKey) : ZygiskMethodSemantic
    data class ThreadsFds(val summaryKey: ZygiskMethodSummaryKey) : ZygiskMethodSemantic
    data class AtexitHandlers(
        val summaryKey: ZygiskMethodSummaryKey,
        val table: ZygiskAtexitObservation,
    ) : ZygiskMethodSemantic
    data class PthreadKeyDestructors(
        val summaryKey: ZygiskMethodSummaryKey,
        val table: ZygiskPthreadKeyObservation,
    ) : ZygiskMethodSemantic
    data class SolistAtexitHeap(
        val summaryKey: ZygiskMethodSummaryKey,
        val accounting: ZygiskSolistAccountingSemantic,
    ) : ZygiskMethodSemantic
    data class SimdStackResidue(
        val summaryKey: ZygiskMethodSummaryKey,
        val observation: ZygiskSimdStackObservation,
    ) : ZygiskMethodSemantic
    data class StartupProcfs(val timing: StartupProcfsTiming) : ZygiskMethodSemantic
    data class ProviderStartupIo(
        val state: StartupIoState,
        val candidate: ProviderFamily?,
        val configuration: ZygiskProviderObservation,
        val io: ZygiskStartupIo,
    ) : ZygiskMethodSemantic
    data class ProviderConfiguration(val configuration: ZygiskProviderObservation) : ZygiskMethodSemantic
}
