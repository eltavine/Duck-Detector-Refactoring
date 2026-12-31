// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.data.startup

import com.eltavine.duckdetector.features.zygisk.domain.ProcfsTimingSample
import com.eltavine.duckdetector.features.zygisk.domain.StartupReadSample
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskReport
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStage
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadObservation
import com.eltavine.duckdetector.features.zygisk.domain.toPackedDomainVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StartupProcfsMethodTest {
    private fun read(sample: ProcfsTimingSample): ZygiskStartupReadObservation {
        fun pair(pid: Int) = List(2) { StartupReadSample(105, 4000, pid + it, 100, 3200, sample) }
        return ZygiskStartupReadObservation.evaluate(pair(11), pair(21), pair(31), requireOrdinary = true)
    }

    @Test fun everyTimingStateIsSupportOnlyAndCannotChangeScoringOrCoverage() {
        val clean = ZygiskReport.loading().copy(
            stage = ZygiskStage.READY,
            fdTrapAvailable = true,
            nativeAvailable = true,
            simdStack = ZygiskSimdStackObservation(ZygiskSimdStackState.COLLECTED),
            atexitTable = ZygiskAtexitObservation(state = ZygiskAtexitState.COLLECTED),
            pthreadKeyTable = ZygiskPthreadKeyObservation(state = ZygiskPthreadKeyState.COLLECTED),
        )
        assertTrue(clean.fullyClean)
        val cases = listOf(
            ProcfsTimingSample.Pair(100, 10, 3, 5), ProcfsTimingSample.Pair(10, 100, 3, 5),
            ProcfsTimingSample.Pair(10, 10, 3, 5), ProcfsTimingSample.ReferenceMissing(2),
            ProcfsTimingSample.Denied(false, 13), ProcfsTimingSample.Unavailable(),
        )
        for (sample in cases) {
            val io = read(sample)
            assertEquals(read(ProcfsTimingSample.Unavailable()).methodResult(), io.methodResult())
            val result = io.procfsMethod()
            assertEquals(ZygiskMethod.STARTUP_PROCFS_TIMING, result.method)
            assertEquals(sample.state.label, result.summary)
            assertEquals(ZygiskMethodOutcome.SUPPORT, result.outcome)
            for (base in listOf(clean, clean.copy(heuristicHitCount = 1), clean.copy(nativeStrongHitCount = 1))) {
                val report = base.copy(startupReadDiff = io, methods = listOf(result))
                assertEquals(base.toPackedDomainVerdict(), report.toPackedDomainVerdict())
                assertEquals(base.fullyClean, report.fullyClean)
                assertEquals(base.effectiveHeuristicHitCount, report.effectiveHeuristicHitCount)
                assertEquals(base.strongHitCount, report.strongHitCount)
            }
        }
    }

    @Test fun missingOrAliasedTransportValuesCannotLeakSentinelsIntoTheReport() {
        listOf(
            validatedProcfsPair(-1, 20, 7, 9),
            validatedProcfsPair(20, -1, 7, 9),
            validatedProcfsPair(20, 10, -1, 9),
            validatedProcfsPair(20, 10, 7, -1),
            validatedProcfsPair(20, 10, 7, 7),
        ).forEach {
            assertEquals(ProcfsTimingSample.Unavailable(), it)
            val io = read(it)
            assertEquals("Unavailable", io.procfsMethod().summary)
            assertEquals(read(ProcfsTimingSample.Pair(20, 10, 7, 9)).methodResult(), io.methodResult())
        }
        val reference = 1_735_689_600_000_000_001L
        val pair = validatedProcfsPair(reference, reference - 1, 100, 101)
        val detail = read(pair).procfsMethod().detail
        assertTrue(detail, detail.contains("Earlier maps ctime (1 ns · ino 100/101)"))
    }

    @Test fun partialRepliesAndSkippedFactoryDoNotManufactureEarlierTimes() {
        val io = read(ProcfsTimingSample.ReferenceMissing(2))
        val partial = io.copy(ordinarySamples = io.ordinarySamples.take(1)).procfsMethod()
        assertEquals("Unavailable", partial.summary)
        assertTrue(partial.detail, partial.detail.contains("Ordinary · Unsupported (numa_maps errno=2) | Unavailable"))
        assertEquals("Unavailable", ZygiskStartupReadObservation().procfsMethod().summary)
    }
}
