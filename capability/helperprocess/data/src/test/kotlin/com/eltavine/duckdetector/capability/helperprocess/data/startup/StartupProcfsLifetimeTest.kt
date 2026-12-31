// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.capability.helperprocess.data.startup

import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Before
import org.junit.Test

class StartupProcfsLifetimeTest {
    @Before @After fun reset() = StartupEarlyIoCapture.resetForTest()

    private val helper = "app:zygisk_read_ord1"
    private val counters = "rchar: 4321\nsyscr: 219\n"
    private val fixture = StartupProcfsSnapshot.capture(12) { throw SecurityException() }

    @Test fun onlyDedicatedHelpersCanPublishAndOnlyOnce() {
        for (suffix in listOf("ord1", "ord2", "az1", "az2", "iso1", "iso2")) {
            reset()
            val instance = if (suffix.startsWith("ord")) "" else ":app.IsolatedService"
            val calls = mutableListOf<String>()
            repeat(2) {
                StartupEarlyIoCapture.captureForFactory("app:zygisk_read_$suffix$instance", {
                    calls += "io"
                    counters
                }) {
                    calls += "metadata"
                    fixture
                }
            }
            assertEquals(listOf("io", "metadata"), calls)
            assertSame(fixture, StartupEarlyIoCapture.takeProcfsSnapshot())
            assertNull(StartupEarlyIoCapture.takeProcfsSnapshot())
        }
    }

    @Test fun mainAndUnrelatedHostProcessesNeverStat() {
        for (name in listOf(null, "app", "app:zygisk_read_host", "app:zygisk_read_ord10", "app:other:zygisk_read_az1")) {
            reset()
            StartupEarlyIoCapture.captureForFactory(name, { counters }) { throw AssertionError(name) }
            assertNull(StartupEarlyIoCapture.takeProcfsSnapshot())
        }
    }

    @Test fun concurrentFactoryCallbacksAndConsumersCannotReplayASnapshot() {
        val workers = Executors.newFixedThreadPool(4)
        val barrier = CyclicBarrier(4)
        try {
            val attempts = List(4) {
                workers.submit<StartupProcfsSnapshot?> {
                    barrier.await(5, TimeUnit.SECONDS)
                    StartupEarlyIoCapture.captureForFactory(helper, { counters }) { fixture }
                    barrier.await(5, TimeUnit.SECONDS)
                    StartupEarlyIoCapture.takeProcfsSnapshot()
                }
            }
            assertEquals(listOf(fixture), attempts.mapNotNull { it.get(10, TimeUnit.SECONDS) })
            assertNull(StartupEarlyIoCapture.takeProcfsSnapshot())
        } finally {
            workers.shutdownNow()
        }
    }

    @Test fun failuresAreIndependentAndNeverRetried() {
        StartupEarlyIoCapture.captureForFactory(helper, { counters }) { error("no metadata") }
        StartupEarlyIoCapture.captureForFactory(helper, { error("late I/O") }) { fixture }
        assertNull(StartupEarlyIoCapture.takeProcfsSnapshot())
        assertNull(StartupEarlyIoCapture.getEarlyError())
        assertEquals(219L, StartupEarlyIoCapture.getEarlySyscr())
        assertEquals(4321L, StartupEarlyIoCapture.getEarlyRchar())
        reset()
        StartupEarlyIoCapture.captureForFactory(helper, { error("no counters") }) { fixture }
        assertEquals("no counters", StartupEarlyIoCapture.getEarlyError())
        assertSame(fixture, StartupEarlyIoCapture.takeProcfsSnapshot())
    }
}
