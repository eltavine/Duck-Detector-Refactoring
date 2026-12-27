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

package com.eltavine.duckdetector.features.lsposed.data.probes.pm

import com.eltavine.duckdetector.core.scan.ScanExecutionGate
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerStage
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerState
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class PackageManagerProbeWorkerTest {

    @Test
    fun `blocked worker times out, suppresses duplicates and lets other scans proceed`() = runBlocking {
        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "pm-probe-worker-test").apply { isDaemon = true }
        }
        val dispatcher = executor.asCoroutineDispatcher()
        val inFlight = AtomicBoolean(false)
        val worker = PackageManagerProbeWorker(dispatcher, inFlight)
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val commits = AtomicInteger(0)
        try {
            val probe = async(Dispatchers.Default) {
                ScanExecutionGate.shared {
                    worker.run(timeoutMillis = 150L) { expiry ->
                        expiry.enter(LSPosedPackageManagerStage.CREATE_SESSION)
                        started.countDown()
                        release.await()
                        expiry.enter(LSPosedPackageManagerStage.COMMIT)
                        commits.incrementAndGet()
                        PackageManagerProbePolicy.fromCallback(4, -103, "expected")
                    }
                }
            }
            assertTrue(started.await(2, TimeUnit.SECONDS))
            val timedOut = withTimeout(2_000L) { probe.await() }
            assertEquals(LSPosedPackageManagerState.TIMED_OUT, timedOut.state)
            assertEquals(LSPosedPackageManagerStage.CREATE_SESSION, timedOut.stage)
            assertTrue(inFlight.get())

            val duplicate = withTimeout(500L) {
                worker.run(timeoutMillis = 1_000L) {
                    PackageManagerProbePolicy.fromCallback(4, -103, "unexpected")
                }
            }
            assertEquals(LSPosedPackageManagerState.UNAVAILABLE, duplicate.state)
            assertTrue(duplicate.detail.orEmpty().contains("still running"))

            assertEquals("other", withTimeout(1_000L) { ScanExecutionGate.shared { "other" } })
            assertEquals("exclusive", withTimeout(1_000L) { ScanExecutionGate.exclusivePhase { "exclusive" } })
        } finally {
            release.countDown()
        }
        awaitCondition { !inFlight.get() }
        assertEquals(0, commits.get())
        dispatcher.close()
    }

    @Test
    fun `worker failure is unavailable with its current stage`() = runBlocking {
        val executor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "pm-probe-worker-failure-test").apply { isDaemon = true }
        }
        val dispatcher = executor.asCoroutineDispatcher()
        val inFlight = AtomicBoolean(false)
        val worker = PackageManagerProbeWorker(dispatcher, inFlight)
        try {
            val result = worker.run(timeoutMillis = 1_000L) { expiry ->
                expiry.enter(LSPosedPackageManagerStage.ARCHIVE)
                throw IOException("archive failed")
            }
            assertEquals(LSPosedPackageManagerState.UNAVAILABLE, result.state)
            assertEquals(LSPosedPackageManagerStage.ARCHIVE, result.stage)
            assertEquals("archive failed", result.detail)
            awaitCondition { !inFlight.get() }
            val next = worker.run(timeoutMillis = 1_000L) {
                PackageManagerProbePolicy.fromCallback(4, -103, "expected")
            }
            assertEquals(LSPosedPackageManagerState.CLEAN_REJECTED, next.state)
            awaitCondition { !inFlight.get() }
            assertFalse(inFlight.get())
        } finally {
            dispatcher.close()
        }
    }

    private fun awaitCondition(
        timeoutMillis: Long = 2_000L,
        condition: () -> Boolean,
    ) {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
        while (!condition()) {
            if (System.nanoTime() > deadline) fail("Condition was not met before timeout.")
            Thread.sleep(10L)
        }
    }
}
