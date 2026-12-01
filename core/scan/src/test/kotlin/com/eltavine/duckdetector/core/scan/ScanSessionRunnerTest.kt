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

package com.eltavine.duckdetector.core.scan

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ScanSessionRunnerTest {

    private val events = mutableListOf<String>()

    @Test
    fun `runs begin, collect and publish in order`() = runTest(UnconfinedTestDispatcher()) {
        val runner = ScanSessionRunner(backgroundScope)

        runner.launch(
            begin = { events += "begin" },
            collect = { events += "collect"; "report" },
            publish = { events += "publish $it" },
        )

        assertEquals(listOf("begin", "collect", "publish report"), events)
    }

    @Test
    fun `begin is visible before the request first suspends`() = runTest(UnconfinedTestDispatcher()) {
        val runner = ScanSessionRunner(backgroundScope)
        val gate = CompletableDeferred<String>()

        runner.launch(begin = { events += "begin" }, collect = { gate.await() }, publish = { events += it })

        assertEquals(listOf("begin"), events)
        gate.complete("done")
        assertEquals(listOf("begin", "done"), events)
    }

    @Test
    fun `newer request suppresses the older result and waits for the running scan`() =
        runTest(UnconfinedTestDispatcher()) {
            val runner = ScanSessionRunner(backgroundScope)
            val first = CompletableDeferred<String>()
            val second = CompletableDeferred<String>()

            runner.launch(begin = { events += "begin 1" }, collect = { events += "collect 1"; first.await() }, publish = { events += "publish $it" })
            runner.launch(begin = { events += "begin 2" }, collect = { events += "collect 2"; second.await() }, publish = { events += "publish $it" })

            assertEquals(listOf("begin 1", "collect 1", "begin 2"), events)
            first.complete("stale")
            assertEquals(listOf("begin 1", "collect 1", "begin 2", "collect 2"), events)
            second.complete("fresh")
            assertEquals(listOf("begin 1", "collect 1", "begin 2", "collect 2", "publish fresh"), events)
        }

    @Test
    fun `requests superseded while queued never collect`() = runTest(UnconfinedTestDispatcher()) {
        val runner = ScanSessionRunner(backgroundScope)
        val running = CompletableDeferred<String>()
        var collections = 0

        runner.launch(begin = {}, collect = { collections++; running.await() }, publish = { events += it })
        runner.launch(begin = {}, collect = { collections++; "queued" }, publish = { events += it })
        val newest = runner.launch(begin = {}, collect = { collections++; "newest" }, publish = { events += it })
        running.complete("stale")

        assertEquals(2, collections)
        assertEquals(listOf("newest"), events)
        assertTrue(runner.isNewest(newest))
    }

    @Test
    fun `a failed scan releases admission for the next request`() {
        val failures = mutableListOf<Throwable>()
        val scope = CoroutineScope(
            UnconfinedTestDispatcher() + SupervisorJob() + CoroutineExceptionHandler { _, error -> failures += error },
        )
        val runner = ScanSessionRunner(scope)

        runner.launch(begin = {}, collect = { error("probe crashed") }, publish = { events += "unexpected" })
        runner.launch(begin = {}, collect = { "recovered" }, publish = { events += it })

        assertEquals(listOf("probe crashed"), failures.map { it.message })
        assertEquals(listOf("recovered"), events)
        scope.cancel()
    }

    @Test
    fun `cancelling the owner scope stops publication`() = runTest {
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler) + Job())
        val runner = ScanSessionRunner(scope)
        val gate = CompletableDeferred<String>()

        runner.launch(begin = { events += "begin" }, collect = { gate.await() }, publish = { events += it })
        runCurrent()
        scope.cancel()
        gate.complete("late")
        advanceUntilIdle()

        assertEquals(listOf("begin"), events)
    }

    @Test
    fun `session ids increase and only the latest is newest`() = runTest(UnconfinedTestDispatcher()) {
        val runner = ScanSessionRunner(backgroundScope)

        val first = runner.launch(begin = {}, collect = { 1 }, publish = {})
        val second = runner.launch(begin = {}, collect = { 2 }, publish = {})

        assertTrue(second.value > first.value)
        assertFalse(runner.isNewest(first))
        assertTrue(runner.isNewest(second))
    }
    @Test
    fun `exclusive scan waits for active scans and blocks new readers`() = runTest(UnconfinedTestDispatcher()) {
        val reader = ScanSessionRunner(backgroundScope)
        val writer = ScanSessionRunner(backgroundScope, exclusive = true)
        val nextReader = ScanSessionRunner(backgroundScope)
        val firstGate = CompletableDeferred<Unit>()
        val writerGate = CompletableDeferred<Unit>()
        reader.launch(begin = {}, collect = {
            events += "reader"; firstGate.await()
        }, publish = {})
        writer.launch(begin = {}, collect = {
            events += "writer"; writerGate.await()
        }, publish = {})
        nextReader.launch(begin = {}, collect = { events += "next" }, publish = {})
        assertEquals(listOf("reader"), events)
        firstGate.complete(Unit)
        assertEquals(listOf("reader", "writer"), events)
        writerGate.complete(Unit)
        assertEquals(listOf("reader", "writer", "next"), events)
    }
    @Test
    fun `superseded request waiting for global gate never collects`() = runTest(UnconfinedTestDispatcher()) {
        val blocker = ScanSessionRunner(backgroundScope, exclusive = true)
        val runner = ScanSessionRunner(backgroundScope)
        val gate = CompletableDeferred<Unit>()
        blocker.launch(begin = {}, collect = { gate.await() }, publish = {})
        runner.launch(begin = {}, collect = { events += "stale"; 1 }, publish = { events += "published $it" })
        runner.launch(begin = {}, collect = { events += "fresh"; 2 }, publish = { events += "published $it" })
        assertTrue(events.isEmpty())
        gate.complete(Unit)
        assertEquals(listOf("fresh", "published 2"), events)
    }

    @Test
    fun `superseded exclusive request waiting for active reader never collects`() = runTest(UnconfinedTestDispatcher()) {
        val blocker = ScanSessionRunner(backgroundScope)
        val runner = ScanSessionRunner(backgroundScope, exclusive = true)
        val gate = CompletableDeferred<Unit>()
        blocker.launch(begin = {}, collect = { gate.await() }, publish = {})
        runner.launch(begin = {}, collect = { events += "stale"; 1 }, publish = { events += "published $it" })
        runner.launch(begin = {}, collect = { events += "fresh"; 2 }, publish = { events += "published $it" })
        gate.complete(Unit)
        assertEquals(listOf("fresh", "published 2"), events)
    }
    @Test
    fun `exclusive timing phase releases its reader and allows parallel trailing work`() = runTest(UnconfinedTestDispatcher()) {
        val reader = ScanSessionRunner(backgroundScope)
        val timing = ScanSessionRunner(backgroundScope)
        val later = ScanSessionRunner(backgroundScope)
        val readerDone = CompletableDeferred<Unit>()
        val timingDone = CompletableDeferred<Unit>()
        val trailingDone = CompletableDeferred<Unit>()
        reader.launch(begin = {}, collect = {
            events += "reader"; readerDone.await()
        }, publish = {})
        timing.launch(begin = {}, collect = {
            events += "pre"
            ScanExecutionGate.exclusivePhase {
                events += "timing"; timingDone.await()
            }
            events += "post"; trailingDone.await()
        }, publish = {})
        later.launch(begin = {}, collect = { events += "later" }, publish = {})
        assertEquals(listOf("reader", "pre"), events)
        readerDone.complete(Unit)
        assertEquals(listOf("reader", "pre", "timing"), events)
        timingDone.complete(Unit)
        assertTrue(events.containsAll(listOf("post", "later")))
        assertFalse(trailingDone.isCompleted)
        trailingDone.complete(Unit)
    }

    @Test
    fun `two readers can enter timing phases without upgrading deadlock`() = runTest(UnconfinedTestDispatcher()) {
        val start = CompletableDeferred<Unit>()
        val first = ScanSessionRunner(backgroundScope)
        val second = ScanSessionRunner(backgroundScope)
        first.launch(begin = {}, collect = {
            start.await(); ScanExecutionGate.exclusivePhase { events += "first" }
        }, publish = { events += "first done" })
        second.launch(begin = {}, collect = {
            start.await(); ScanExecutionGate.exclusivePhase { events += "second" }
        }, publish = { events += "second done" })
        start.complete(Unit)
        assertEquals(setOf("first", "second", "first done", "second done"), events.toSet())
    }

    @Test
    fun `cancelled phase waiting for readers does not strand admission`() = runTest(UnconfinedTestDispatcher()) {
        val scope = CoroutineScope(UnconfinedTestDispatcher(testScheduler) + Job())
        val reader = CompletableDeferred<Unit>()
        val readerRunner = ScanSessionRunner(backgroundScope)
        readerRunner.launch(begin = {}, collect = { reader.await() }, publish = {})
        val timing = ScanSessionRunner(scope)
        timing.launch(begin = {}, collect = {
            ScanExecutionGate.exclusivePhase { events += "unexpected" }
        }, publish = {})
        scope.cancel()
        reader.complete(Unit)
        ScanSessionRunner(backgroundScope).launch(begin = {}, collect = { events += "recovered" }, publish = {})
        assertEquals(listOf("recovered"), events)
    }
}
