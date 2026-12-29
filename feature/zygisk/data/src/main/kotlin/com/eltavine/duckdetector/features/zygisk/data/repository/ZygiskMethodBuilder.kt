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

import com.eltavine.duckdetector.features.zygisk.data.fdtrap.ZygiskFdTrapDetectionResult
import com.eltavine.duckdetector.features.zygisk.data.native.ZygiskNativeSnapshot
import com.eltavine.duckdetector.features.zygisk.data.native.ZygiskSolistAccountingObservation
import com.eltavine.duckdetector.features.zygisk.data.native.ZygiskSolistAccountingState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState
import com.eltavine.duckdetector.features.zygisk.data.fdtrap.ZygiskFdTrapNativeBridge
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSummaryKey
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSolistAccountingSemantic

internal fun buildZygiskMethods(
    fdTrap: ZygiskFdTrapDetectionResult,
    snapshot: ZygiskNativeSnapshot,
): List<ZygiskMethodResult> {
    val heuristicFamilies = listOf(
        snapshot.solistHitCount,
        snapshot.vmapHitCount,
        maxOf(snapshot.atexitHitCount, if (snapshot.atexitTable.hasEvidence) 1 else 0),
        maxOf(snapshot.pthreadKeyHitCount, if (snapshot.pthreadKeyTable.hasEvidence) 1 else 0),
        snapshot.smapsHitCount,
        snapshot.heapHitCount,
        snapshot.threadHitCount,
        snapshot.fdHitCount,
    ).count { it > 0 }

    val hasNativeHeuristic = snapshot.simdStack.hasEvidence || snapshot.heuristicHitCount > 0 ||
        snapshot.atexitTable.hasEvidence ||
        snapshot.pthreadKeyTable.hasEvidence

    return listOf(
        ZygiskMethodResult(
            method = ZygiskMethod.CROSS_PROCESS_FD_TRAP,
            summary = when {
                fdTrap.detected -> fdTrap.summary
                fdTrap.available -> "Clean"
                else -> "Unavailable"
            },
            outcome = when {
                fdTrap.detected -> ZygiskMethodOutcome.DETECTED
                fdTrap.available -> ZygiskMethodOutcome.CLEAN
                else -> ZygiskMethodOutcome.SUPPORT
            },
            detail = fdTrap.detail.ifBlank {
                "Creates a deleted-path trap descriptor in the app process and verifies it from a specialized child process."
            },
            copySemantic = ZygiskMethodSemantic.FdTrap(
                summaryKey = fdSummaryKey(fdTrap),
                detail = fdTrap.detail.takeIf { it.isNotBlank() },
                detailKind = fdTrap.detailKind,
                detailParameter = fdTrap.detailParameter,
            ),
        ),
        ZygiskMethodResult(
            method = ZygiskMethod.NATIVE_SNAPSHOT,
            summary = when {
                !snapshot.available -> "Unavailable"
                snapshot.strongHitCount > 0 || hasNativeHeuristic -> "Signals captured"
                else -> "Clean"
            },
            outcome = when {
                !snapshot.available -> ZygiskMethodOutcome.SUPPORT
                snapshot.strongHitCount > 0 -> ZygiskMethodOutcome.DETECTED
                hasNativeHeuristic -> ZygiskMethodOutcome.WARNING
                else -> ZygiskMethodOutcome.CLEAN
            },
            detail = "Collects linker, namespace, maps, smaps, atexit, pthread_key, thread, fd, and heap traces from the current app process.",
            copySemantic = ZygiskMethodSemantic.NativeSnapshot(
                if (!snapshot.available) ZygiskMethodSummaryKey.UNAVAILABLE
                else if (snapshot.strongHitCount > 0 || hasNativeHeuristic) ZygiskMethodSummaryKey.SIGNALS_CAPTURED
                else ZygiskMethodSummaryKey.CLEAN,
            ),
        ),
        ZygiskMethodResult(
            method = ZygiskMethod.LINKER_AND_NAMESPACE,
            summary = when {
                snapshot.linkerHookHitCount > 0 || snapshot.namespaceHitCount > 0 -> "Bypassed"
                !snapshot.available -> "Unavailable"
                else -> "Clean"
            },
            outcome = when {
                snapshot.linkerHookHitCount > 0 || snapshot.namespaceHitCount > 0 -> ZygiskMethodOutcome.DETECTED
                !snapshot.available -> ZygiskMethodOutcome.SUPPORT
                else -> ZygiskMethodOutcome.CLEAN
            },
            detail = "Checks whether linker entry points still belong to the expected loader and whether restricted-path libraries appear in the current process. The check that an entry point immediately branches out of the loader decodes arm64 instructions, so on other ABIs only the owning-image check runs.",
            copySemantic = ZygiskMethodSemantic.LinkerNamespace(
                if (snapshot.linkerHookHitCount > 0 || snapshot.namespaceHitCount > 0) ZygiskMethodSummaryKey.BYPASSED
                else if (!snapshot.available) ZygiskMethodSummaryKey.UNAVAILABLE
                else ZygiskMethodSummaryKey.CLEAN,
            ),
        ),
        ZygiskMethodResult(
            method = ZygiskMethod.MAPS_AND_SMAPS,
            summary = when {
                !snapshot.available -> "Unavailable"
                snapshot.vmapHitCount + snapshot.smapsHitCount > 0 -> "Anomalies"
                else -> "Clean"
            },
            outcome = when {
                !snapshot.available -> ZygiskMethodOutcome.SUPPORT
                snapshot.vmapHitCount + snapshot.smapsHitCount > 0 -> ZygiskMethodOutcome.WARNING
                else -> ZygiskMethodOutcome.CLEAN
            },
            detail = "Looks for suspicious executable mappings, deleted loaders, JIT drift, and dirty system library pages.",
            copySemantic = ZygiskMethodSemantic.MapsSmaps(
                if (!snapshot.available) ZygiskMethodSummaryKey.UNAVAILABLE
                else if (snapshot.vmapHitCount + snapshot.smapsHitCount > 0) ZygiskMethodSummaryKey.ANOMALIES
                else ZygiskMethodSummaryKey.CLEAN,
            ),
        ),
        ZygiskMethodResult(
            method = ZygiskMethod.THREADS_AND_FDS,
            summary = when {
                !snapshot.available -> "Unavailable"
                snapshot.tracerPid > 0 || snapshot.threadHitCount + snapshot.fdHitCount > 0 -> "Residue"
                snapshot.tracerPid < 0 -> "Partial coverage"
                else -> "Clean"
            },
            outcome = when {
                !snapshot.available -> ZygiskMethodOutcome.SUPPORT
                snapshot.tracerPid > 0 -> ZygiskMethodOutcome.DETECTED
                snapshot.threadHitCount + snapshot.fdHitCount > 0 -> ZygiskMethodOutcome.WARNING
                snapshot.tracerPid < 0 -> ZygiskMethodOutcome.SUPPORT
                else -> ZygiskMethodOutcome.CLEAN
            },
            detail = "Correlates TracerPid, suspicious thread names, and open descriptor targets that frequently survive runtime tampering stacks.",
            copySemantic = ZygiskMethodSemantic.ThreadsFds(
                when {
                    !snapshot.available -> ZygiskMethodSummaryKey.UNAVAILABLE
                    snapshot.tracerPid > 0 || snapshot.threadHitCount + snapshot.fdHitCount > 0 -> ZygiskMethodSummaryKey.RESIDUE
                    snapshot.tracerPid < 0 -> ZygiskMethodSummaryKey.PARTIAL_COVERAGE
                    else -> ZygiskMethodSummaryKey.CLEAN
                },
            ),
        ),
        ZygiskMethodResult(
            method = ZygiskMethod.ATEXIT_HANDLERS,
            summary = if (snapshot.atexitTable.hasEvidence) "Residue observed" else snapshot.atexitTable.state.label,
            outcome = when {
                snapshot.atexitTable.hasEvidence -> ZygiskMethodOutcome.WARNING
                snapshot.atexitTable.state == ZygiskAtexitState.COLLECTED -> ZygiskMethodOutcome.CLEAN
                else -> ZygiskMethodOutcome.SUPPORT
            },
            detail = snapshot.atexitTable.detail + " Entries: ${snapshot.atexitTable.entries}; " +
                "cleared: ${snapshot.atexitTable.nullEntries}; " +
                "metadata extracted: ${snapshot.atexitTable.extractedEntries}; " +
                "runtime-adjacent gaps: ${snapshot.atexitTable.anchoredGaps}; " +
                "anonymous callbacks: ${snapshot.atexitTable.anonymousCallbacks}; " +
                "unmapped callbacks: ${snapshot.atexitTable.unmappedCallbacks}. " +
                "These observations do not identify an injection framework or version.",
            copySemantic = ZygiskMethodSemantic.AtexitHandlers(
                summaryKey = if (snapshot.atexitTable.hasEvidence) ZygiskMethodSummaryKey.RESIDUE_OBSERVED
                else atexitSummaryKey(snapshot.atexitTable.state),
                table = snapshot.atexitTable,
            ),
        ),
        ZygiskMethodResult(
            method = ZygiskMethod.PTHREAD_KEY_DESTRUCTORS,
            summary = if (snapshot.pthreadKeyTable.hasEvidence) "Residue observed" else snapshot.pthreadKeyTable.state.label,
            outcome = when {
                snapshot.pthreadKeyTable.hasEvidence -> ZygiskMethodOutcome.WARNING
                snapshot.pthreadKeyTable.state == ZygiskPthreadKeyState.COLLECTED -> ZygiskMethodOutcome.CLEAN
                else -> ZygiskMethodOutcome.SUPPORT
            },
            detail = snapshot.pthreadKeyTable.detail + " Active: ${snapshot.pthreadKeyTable.activeKeys}; " +
                "deleted: ${snapshot.pthreadKeyTable.deletedKeys}; " +
                "stale unmapped destructors: ${snapshot.pthreadKeyTable.staleUnmappedDestructors}; " +
                "dangling active destructors: ${snapshot.pthreadKeyTable.danglingActiveDestructors}; " +
                "anonymous destructors: ${snapshot.pthreadKeyTable.anonymousDestructors}. " +
                "Normal library unloading after pthread_key_delete can also leave stale pointers; " +
                "these observations do not identify an injection framework or version.",
            copySemantic = ZygiskMethodSemantic.PthreadKeyDestructors(
                summaryKey = if (snapshot.pthreadKeyTable.hasEvidence) ZygiskMethodSummaryKey.RESIDUE_OBSERVED
                else pthreadSummaryKey(snapshot.pthreadKeyTable.state),
                table = snapshot.pthreadKeyTable,
            ),
        ),
        ZygiskMethodResult(
            method = ZygiskMethod.SOLIST_ATEXIT_HEAP,
            summary = when {
                !snapshot.available -> "Unavailable"
                heuristicFamilies > 0 -> "Drift"
                snapshot.solistAccounting.state == ZygiskSolistAccountingState.PARTIAL ||
                    snapshot.solistAccounting.state == ZygiskSolistAccountingState.UNAVAILABLE -> "Partial coverage"
                else -> "Clean"
            },
            outcome = when {
                !snapshot.available -> ZygiskMethodOutcome.SUPPORT
                heuristicFamilies > 0 -> ZygiskMethodOutcome.WARNING
                snapshot.solistAccounting.state == ZygiskSolistAccountingState.PARTIAL ||
                    snapshot.solistAccounting.state == ZygiskSolistAccountingState.UNAVAILABLE -> ZygiskMethodOutcome.SUPPORT
                else -> ZygiskMethodOutcome.CLEAN
            },
            detail = buildSolistAccountingDetail(snapshot.solistAccounting),
            copySemantic = ZygiskMethodSemantic.SolistAtexitHeap(
                summaryKey = when {
                    !snapshot.available -> ZygiskMethodSummaryKey.UNAVAILABLE
                    heuristicFamilies > 0 -> ZygiskMethodSummaryKey.DRIFT
                    snapshot.solistAccounting.state == ZygiskSolistAccountingState.PARTIAL ||
                        snapshot.solistAccounting.state == ZygiskSolistAccountingState.UNAVAILABLE ->
                        ZygiskMethodSummaryKey.PARTIAL_COVERAGE
                    else -> ZygiskMethodSummaryKey.CLEAN
                },
                accounting = snapshot.solistAccounting.toSemantic(),
            ),
        ),
        ZygiskMethodResult(
            method = ZygiskMethod.SIMD_STACK_RESIDUE,
            summary = if (snapshot.simdStack.hasEvidence) "Descriptor residue observed"
                else snapshot.simdStack.state.label,
            outcome = when {
                snapshot.simdStack.hasEvidence -> ZygiskMethodOutcome.WARNING
                snapshot.simdStack.state == ZygiskSimdStackState.COLLECTED -> ZygiskMethodOutcome.CLEAN
                else -> ZygiskMethodOutcome.SUPPORT
            },
            detail = "Checks early main-stack SIMD save areas on ARM64 Android 13–15. " +
                "Locators: ${snapshot.simdStack.locators}; descriptor lanes: ${snapshot.simdStack.descriptors}. " +
                "A locator alone is benign; no locator means inconclusive coverage. " +
                "JNI signature residue is heuristic and can have legitimate causes.",
            copySemantic = ZygiskMethodSemantic.SimdStackResidue(
                summaryKey = if (snapshot.simdStack.hasEvidence) ZygiskMethodSummaryKey.DESCRIPTOR_RESIDUE_OBSERVED
                else simdSummaryKey(snapshot.simdStack.state),
                observation = snapshot.simdStack,
            ),
        ),
    )
}

private fun fdSummaryKey(fd: ZygiskFdTrapDetectionResult): ZygiskMethodSummaryKey = when (fd.resultCode) {
    ZygiskFdTrapNativeBridge.RESULT_CLEAN -> ZygiskMethodSummaryKey.CLEAN
    ZygiskFdTrapNativeBridge.RESULT_EBADF -> ZygiskMethodSummaryKey.FD_CLOSED_DURING_SPECIALIZATION
    ZygiskFdTrapNativeBridge.RESULT_CORRUPTION -> ZygiskMethodSummaryKey.FD_TRAP_SIGNATURE_MISMATCH
    ZygiskFdTrapNativeBridge.RESULT_PROCFS_ANOMALY -> ZygiskMethodSummaryKey.FD_DESCRIPTOR_STATE_DRIFT
    ZygiskFdTrapNativeBridge.RESULT_BIND_FAILED -> ZygiskMethodSummaryKey.FD_SERVICE_BIND_FAILED
    ZygiskFdTrapNativeBridge.RESULT_TIMEOUT -> ZygiskMethodSummaryKey.FD_SERVICE_TIMEOUT
    ZygiskFdTrapNativeBridge.RESULT_NATIVE_UNAVAILABLE -> ZygiskMethodSummaryKey.FD_NATIVE_HELPER_UNAVAILABLE
    ZygiskFdTrapNativeBridge.RESULT_SKIPPED -> ZygiskMethodSummaryKey.FD_SKIPPED
    else -> ZygiskMethodSummaryKey.UNAVAILABLE
}

private fun atexitSummaryKey(state: ZygiskAtexitState): ZygiskMethodSummaryKey = when (state) {
    ZygiskAtexitState.NOT_COLLECTED -> ZygiskMethodSummaryKey.NOT_COLLECTED
    ZygiskAtexitState.COLLECTED -> ZygiskMethodSummaryKey.EVALUATED
    ZygiskAtexitState.UNSUPPORTED -> ZygiskMethodSummaryKey.UNSUPPORTED
    ZygiskAtexitState.UNAVAILABLE -> ZygiskMethodSummaryKey.UNAVAILABLE
    ZygiskAtexitState.PERMISSION_DENIED -> ZygiskMethodSummaryKey.PERMISSION_LIMITED
    ZygiskAtexitState.BUSY -> ZygiskMethodSummaryKey.BUSY
    ZygiskAtexitState.INVALID -> ZygiskMethodSummaryKey.INVALID_LAYOUT
    ZygiskAtexitState.PARTIAL -> ZygiskMethodSummaryKey.PARTIALLY_EVALUATED
}

private fun pthreadSummaryKey(state: ZygiskPthreadKeyState): ZygiskMethodSummaryKey = when (state) {
    ZygiskPthreadKeyState.NOT_COLLECTED -> ZygiskMethodSummaryKey.NOT_COLLECTED
    ZygiskPthreadKeyState.COLLECTED -> ZygiskMethodSummaryKey.EVALUATED
    ZygiskPthreadKeyState.UNSUPPORTED -> ZygiskMethodSummaryKey.UNSUPPORTED
    ZygiskPthreadKeyState.UNAVAILABLE -> ZygiskMethodSummaryKey.UNAVAILABLE
    ZygiskPthreadKeyState.PERMISSION_DENIED -> ZygiskMethodSummaryKey.PERMISSION_LIMITED
    ZygiskPthreadKeyState.INVALID -> ZygiskMethodSummaryKey.INVALID_LAYOUT
    ZygiskPthreadKeyState.PARTIAL -> ZygiskMethodSummaryKey.PARTIALLY_EVALUATED
}

private fun simdSummaryKey(state: ZygiskSimdStackState): ZygiskMethodSummaryKey = when (state) {
    ZygiskSimdStackState.NOT_COLLECTED -> ZygiskMethodSummaryKey.NOT_COLLECTED
    ZygiskSimdStackState.UNSUPPORTED -> ZygiskMethodSummaryKey.UNSUPPORTED
    ZygiskSimdStackState.UNAVAILABLE -> ZygiskMethodSummaryKey.UNAVAILABLE
    ZygiskSimdStackState.ANCHOR_UNAVAILABLE -> ZygiskMethodSummaryKey.ANCHOR_UNAVAILABLE
    ZygiskSimdStackState.LOCATOR_NOT_OBSERVED -> ZygiskMethodSummaryKey.LOCATOR_NOT_OBSERVED
    ZygiskSimdStackState.COLLECTED -> ZygiskMethodSummaryKey.COLLECTED
}

private fun ZygiskSolistAccountingObservation.toSemantic() = ZygiskSolistAccountingSemantic(
    state = when (state) {
        ZygiskSolistAccountingState.NOT_EVALUATED ->
            com.eltavine.duckdetector.features.zygisk.domain.ZygiskSolistAccountingState.NOT_EVALUATED
        ZygiskSolistAccountingState.EVALUATED ->
            com.eltavine.duckdetector.features.zygisk.domain.ZygiskSolistAccountingState.EVALUATED
        ZygiskSolistAccountingState.PARTIAL ->
            com.eltavine.duckdetector.features.zygisk.domain.ZygiskSolistAccountingState.PARTIAL
        ZygiskSolistAccountingState.UNAVAILABLE ->
            com.eltavine.duckdetector.features.zygisk.domain.ZygiskSolistAccountingState.UNAVAILABLE
    },
    countersEvaluated = countersEvaluated,
    allocatorEvaluated = allocatorEvaluated,
    dlpiAdds = dlpiAdds,
    dlpiSubs = dlpiSubs,
    observedEntries = observedEntries,
    matchedBlocks = matchedBlocks,
    unfilledHoles = unfilledHoles,
    reclaimedBlocks = reclaimedBlocks,
    reason = reason,
)

private fun buildSolistAccountingDetail(accounting: ZygiskSolistAccountingObservation): String {
    val base = "Uses weaker corroboration probes for module unload drift, atexit routing, pthread_key destructors, and jemalloc free-kept entropy."
    if (accounting.state == ZygiskSolistAccountingState.NOT_EVALUATED) {
        return base
    }
    val reasonSuffix = accounting.reason.takeIf { it.isNotBlank() }?.let { "; reason=$it" }.orEmpty()
    return "$base Linker accounting=${accounting.state.name.lowercase()} " +
        "(counters=${accounting.countersEvaluated}, allocator=${accounting.allocatorEvaluated}, " +
        "adds=${accounting.dlpiAdds}, subs=${accounting.dlpiSubs}, entries=${accounting.observedEntries}, " +
        "matchedBlocks=${accounting.matchedBlocks}, holes=${accounting.unfilledHoles}, " +
        "reclaimed=${accounting.reclaimedBlocks}$reasonSuffix)."
}
