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
        ),
    )
}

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
