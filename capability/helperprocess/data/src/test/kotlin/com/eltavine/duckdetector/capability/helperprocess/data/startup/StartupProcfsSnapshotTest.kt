// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.capability.helperprocess.data.startup

import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupProcfsSnapshot.Failure
import com.eltavine.duckdetector.capability.helperprocess.data.startup.StartupProcfsSnapshot.Node
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class StartupProcfsSnapshotTest {
    @Test fun referenceFirstAndFullPrecisionAcrossSecondBoundary() {
        val paths = mutableListOf<String>()
        val snapshot = StartupProcfsSnapshot.capture(4321) { path ->
            paths += path
            if (paths.size == 1) Node(1, 1234, 2, 3) else Node(1, 2222, 1, 999_999_999)
        }
        assertEquals(listOf("/proc/self/numa_maps", "/proc/self/maps"), paths)
        assertEquals(4321, snapshot.pid)
        assertNull(snapshot.failure)
        assertEquals(4L, snapshot.reference.ctimeNs - snapshot.maps.ctimeNs)
    }

    @Test fun missingPermissionDoesNotAdvanceOrDiscardFailurePosition() {
        for (deniedAt in 1..2) {
            var calls = 0
            val snapshot = StartupProcfsSnapshot.capture(123) {
                if (++calls == deniedAt) throw SecurityException()
                Node(1, 5, 1, 0)
            }
            assertEquals(deniedAt, calls)
            assertEquals(Failure.PERMISSION_LIMITED, snapshot.failure)
            assertEquals(deniedAt == 1, snapshot.reference == null)
            assertNull(snapshot.maps)
        }
    }

    @Test fun malformedAttributesAndClockOverflowAreUnavailable() {
        for (invalid in listOf<() -> Node>(
            { Node(1, 0, 1, 0) }, { Node(1, 1, 0, 3) }, { Node(1, 1, 3, -1) },
            { Node(1, 1, 3, 1_000_000_000) }, { Node(1, 1, Long.MAX_VALUE, 1) },
            { Node(1, 1, 9_223_372_036, 854_775_808) },
        )) {
            val sample = StartupProcfsSnapshot.capture(123) { invalid() }
            assertEquals(Failure.UNAVAILABLE, sample.failure)
            assertNull(sample.maps)
        }
    }

    @Test fun mismatchedFilesystemsAndAliasedFilesCannotYieldPairs() {
        val ref = Node(2, 3, 1, 0)
        listOf(ref, Node(3, 4, 1, 2)).forEach { target ->
            val sample = StartupProcfsSnapshot.capture(123) { path ->
                if (path.endsWith("/maps")) target else ref
            }
            assertEquals(Failure.UNAVAILABLE, sample.failure)
        }
    }
}
