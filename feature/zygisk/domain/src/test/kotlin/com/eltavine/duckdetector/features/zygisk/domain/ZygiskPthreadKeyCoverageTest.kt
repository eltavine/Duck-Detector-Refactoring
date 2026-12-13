// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ZygiskPthreadKeyCoverageTest {
    private fun report(state: ZygiskPthreadKeyState) = ZygiskReport(
        stage = ZygiskStage.READY,
        fdTrapAvailable = true,
        fdTrapDetected = false,
        nativeAvailable = true,
        heapAvailable = true,
        nativeStrongHitCount = 0,
        heuristicHitCount = 0,
        tracerPid = 0,
        signals = emptyList(),
        methods = emptyList(),
        references = emptyList(),
        simdStack = ZygiskSimdStackObservation(ZygiskSimdStackState.COLLECTED, 1, 0),
        atexitTable = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED),
        pthreadKeyTable = ZygiskPthreadKeyObservation(state = state),
    )

    @Test
    fun onlyEvaluatedPthreadKeyTableAllowsAnAllClear() {
        assertEquals(DetectorStatus.allClear(), report(ZygiskPthreadKeyState.COLLECTED).toDetectorStatus())
        ZygiskPthreadKeyState.entries.filter { it != ZygiskPthreadKeyState.COLLECTED }.forEach { state ->
            val current = report(state)
            assertFalse(state.name, current.fullyClean)
            assertTrue(state.name, current.supportOnly)
        }
    }

    @Test
    fun pthreadKeyEvidenceRetainsAtLeastWarningEvenWithoutAggregateCounter() {
        listOf(ZygiskPthreadKeyState.COLLECTED, ZygiskPthreadKeyState.PARTIAL).forEach { state ->
            listOf(
                ZygiskPthreadKeyObservation(state = state, activeKeys = 2, deletedKeys = 1, staleUnmappedDestructors = 1),
                ZygiskPthreadKeyObservation(state = state, activeKeys = 2, danglingActiveDestructors = 1),
                ZygiskPthreadKeyObservation(state = state, activeKeys = 2, anonymousDestructors = 1),
            ).forEach { table ->
                val observed = report(state).copy(pthreadKeyTable = table)
                assertFalse(observed.fullyClean)
                assertFalse(observed.supportOnly)
                assertEquals(DetectorStatus.warning(), observed.toDetectorStatus())
            }
        }
    }

    @Test
    fun atexitAndPthreadKeyEvidenceTogetherEscalateToDanger() {
        val converged = report(ZygiskPthreadKeyState.COLLECTED).copy(
            atexitTable = ZygiskAtexitObservation(
                state = ZygiskAtexitState.COLLECTED,
                entries = 10,
                extractedEntries = 3,
                metadataDrift = true,
            ),
            pthreadKeyTable = ZygiskPthreadKeyObservation(
                state = ZygiskPthreadKeyState.COLLECTED,
                activeKeys = 3,
                deletedKeys = 1,
                staleUnmappedDestructors = 1,
            ),
        )
        assertEquals(2, converged.effectiveHeuristicHitCount)
        assertEquals(DetectorStatus.danger(), converged.toDetectorStatus())
    }
}
