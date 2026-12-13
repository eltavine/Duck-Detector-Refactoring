// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import org.junit.Assert.*
import org.junit.Test

class ZygiskAtexitCoverageTest {
    private fun report(state: ZygiskAtexitState) = ZygiskReport(
        stage = ZygiskStage.READY, fdTrapAvailable = true, fdTrapDetected = false,
        nativeAvailable = true, heapAvailable = true, nativeStrongHitCount = 0,
        heuristicHitCount = 0, tracerPid = 0, signals = emptyList(),
        methods = emptyList(), references = emptyList(),
        simdStack = ZygiskSimdStackObservation(ZygiskSimdStackState.COLLECTED, 1, 0),
        atexitTable = ZygiskAtexitObservation(state = state),
        pthreadKeyTable = ZygiskPthreadKeyObservation(state = ZygiskPthreadKeyState.COLLECTED),
    )

    @Test fun onlyEvaluatedTableAllowsAnAllClear() {
        assertEquals(DetectorStatus.allClear(), report(ZygiskAtexitState.COLLECTED).toDetectorStatus())
        ZygiskAtexitState.entries.filter { it != ZygiskAtexitState.COLLECTED }.forEach { state ->
            val report = report(state)
            assertFalse(state.name, report.fullyClean)
            assertTrue(state.name, report.supportOnly)
        }
    }

    @Test fun incompleteCoveragePreservesObservedEvidence() {
        val warning = report(ZygiskAtexitState.PARTIAL).copy(heuristicHitCount = 1)
        assertEquals(DetectorStatus.warning(), warning.toDetectorStatus())
        assertFalse(warning.supportOnly)
    }

    @Test fun tableEvidenceCannotBeClearedByAnEmptyAggregateCounter() {
        listOf(ZygiskAtexitState.COLLECTED, ZygiskAtexitState.PARTIAL).forEach { state ->
            listOf(
                ZygiskAtexitObservation(state = state, entries = 10, anonymousCallbacks = 1),
                ZygiskAtexitObservation(state = state, entries = 10, unmappedCallbacks = 1),
                ZygiskAtexitObservation(state = state, entries = 10, extractedEntries = 3, metadataDrift = true),
            ).forEach { table ->
                val observed = report(state).copy(atexitTable = table)
                assertFalse(observed.fullyClean)
                assertFalse(observed.supportOnly)
                assertEquals(DetectorStatus.warning(), observed.toDetectorStatus())
            }
        }
    }
}
