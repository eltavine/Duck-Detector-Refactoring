// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import org.junit.Assert.*
import org.junit.Test

class ZygiskSimdStackCoverageTest {
    private fun report(observation: ZygiskSimdStackObservation) = ZygiskReport.loading().copy(
        stage = ZygiskStage.READY, fdTrapAvailable = true, nativeAvailable = true,
        tracerPid = 0, simdStack = observation,
        atexitTable = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED),
        pthreadKeyTable = ZygiskPthreadKeyObservation(state = ZygiskPthreadKeyState.COLLECTED),
    )

    @Test fun locatorAloneIsBenignAndMissingCoverageIsNotClean() {
        val benign = report(ZygiskSimdStackObservation(ZygiskSimdStackState.COLLECTED, 1, 0))
        assertEquals(DetectorStatus.allClear(), benign.toDetectorStatus())
        ZygiskSimdStackState.entries.filter { it != ZygiskSimdStackState.COLLECTED }.forEach {
            val missing = report(ZygiskSimdStackObservation(it))
            assertFalse(missing.fullyClean)
            assertTrue(missing.supportOnly)
        }
    }

    @Test fun residueWarnsWithoutAddingAnEscalationFamily() {
        val observed = report(ZygiskSimdStackObservation(ZygiskSimdStackState.COLLECTED, 1, 1))
        assertEquals(0, observed.strongHitCount)
        assertEquals(1, observed.effectiveHeuristicHitCount)
        assertEquals(DetectorStatus.warning(), observed.toDetectorStatus())
        assertEquals(DetectorStatus.warning(), observed.copy(heuristicHitCount = 1).toDetectorStatus())
        assertEquals(DetectorStatus.danger(), observed.copy(nativeStrongHitCount = 1).toDetectorStatus())
    }
}
