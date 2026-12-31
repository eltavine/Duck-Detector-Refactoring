// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.domain

import org.junit.Assert.assertEquals
import org.junit.Test

class StartupProcfsTimingTest {
    private val earlier = ProcfsTimingSample.Pair(100, 99, 4, 24)
    private val later = ProcfsTimingSample.Pair(99, 100, 24, 4)

    @Test fun onlyCtimeOrderCountsEvenWhenInodeOrderDisagrees() {
        assertEquals(ProcfsTimingState.OBSERVED, earlier.state)
        assertEquals(ProcfsTimingState.NOT_OBSERVED, later.state)
        assertEquals(ProcfsTimingState.INCONCLUSIVE, earlier.copy(mapsNs = 100).state)
        assertEquals("1 ns · ino 4/24", earlier.measurement())
        assertEquals("-1 ns · ino 24/4", later.measurement())
    }

    @Test fun malformedPairsNeverSupplyTiming() {
        listOf(
            earlier.copy(referenceNs = 0), earlier.copy(mapsNs = -1), earlier.copy(mapsInode = 0),
            earlier.copy(referenceInode = -1), earlier.copy(mapsInode = 4),
        ).forEach {
            assertEquals(ProcfsTimingState.UNAVAILABLE, it.state)
            assertEquals("", it.measurement())
        }
    }

    @Test fun noVotingAndNoTrustedRole() {
        fun batch(value: ProcfsTimingSample): StartupProcfsTiming {
            val group = listOf(value, value)
            return StartupProcfsTiming(group, group, group)
        }
        assertEquals(ProcfsTimingState.OBSERVED, batch(earlier).state)
        assertEquals(ProcfsTimingState.NOT_OBSERVED, batch(later).state)
        assertEquals(ProcfsTimingState.INCONCLUSIVE, batch(earlier).copy(ordinary = listOf(earlier, later)).state)
        assertEquals(ProcfsTimingState.INCONCLUSIVE, batch(earlier).copy(appZygote = listOf(later, later)).state)
        assertEquals(ProcfsTimingState.UNAVAILABLE, batch(earlier).copy(plain = listOf(earlier)).state)
        assertEquals(ProcfsTimingState.UNSUPPORTED, batch(ProcfsTimingSample.ReferenceMissing(2)).state)
        assertEquals(ProcfsTimingState.PERMISSION_LIMITED, batch(ProcfsTimingSample.Denied(false, 13)).state)
        assertEquals(ProcfsTimingState.UNAVAILABLE, batch(ProcfsTimingSample.Unavailable()).state)
    }

    @Test fun reusedPidInvalidatesBothCopiesEvenAcrossRoles() {
        fun sample(pid: Int) = StartupReadSample(100, 1000, pid, procfs = earlier)
        val timing = StartupProcfsTiming.from(
            ZygiskStartupReadObservation(
                plainSamples = listOf(sample(30), sample(31)),
                appZygoteSamples = listOf(sample(32), sample(33)),
                ordinarySamples = listOf(sample(30), sample(34)),
            ),
        )
        assertEquals(ProcfsTimingState.UNAVAILABLE, timing.state)
        assertEquals(ProcfsTimingState.UNAVAILABLE, timing.plain.first().state)
        assertEquals(ProcfsTimingState.UNAVAILABLE, timing.ordinary.first().state)
        assertEquals(earlier, timing.plain.last())
    }
}
