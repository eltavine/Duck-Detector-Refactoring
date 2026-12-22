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

package com.eltavine.duckdetector.integrity

import com.eltavine.duckdetector.core.native.NativeArtMethodIntegrityBridge as Art
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Test

class CardIntegrityAuditTest {
    @Test
    fun `the dashboard worker runs off the caller thread and appends integrity classes`() = runBlocking {
        val caller = Thread.currentThread()
        var auditedClasses: List<Class<*>> = emptyList()
        val audit = CardIntegrityAudit(
            methods = { classes ->
                assertNotSame(caller, Thread.currentThread())
                auditedClasses = classes.toList()
                Art.FLAG_NONE
            },
            stack = {
                assertNotSame(caller, Thread.currentThread())
                StackAuditResult(resolved = 1)
            },
        )
        val result = audit.inspect(listOf(javaClass, javaClass))
        assertEquals(listOf("No indicators observed", "No loader mismatch observed"), result.block.rows.map { it.value })
        assertFalse(result.needsReview)
        assertEquals(listOf(javaClass, CardIntegrityAudit::class.java, StackIntegrityGuard::class.java), auditedClasses)
    }

    @Test
    fun `observations beat partial coverage flag and incomplete stack stays inconclusive`() = runTest {
        val flags = Art.FLAG_PARTIAL or Art.FLAG_UNEXPECTED_NATIVE
        val result = CardIntegrityAudit(
            StandardTestDispatcher(testScheduler),
            methods = { flags },
            stack = { StackAuditResult(unresolved = 2, emptyStacks = 1, truncated = true) },
        ).inspect(listOf(javaClass))
        val rows = result.block.rows
        assertTrue(result.needsReview)
        assertEquals("Review (partial coverage)", rows[0].value)
        assertEquals("unexpected native modifier", rows[0].detail)
        assertEquals("Inconclusive", rows[1].value)
        assertTrue(rows[1].detail.orEmpty().contains("Sampling limit reached"))
    }

    @Test
    fun `new ART flags and unexpected native stack frames surface observations`() = runTest {
        val worker = StandardTestDispatcher(testScheduler)
        val flagCases = listOf(
            Art.FLAG_DECLARING_CLASS_MISMATCH to "declaring class mismatch",
            Art.FLAG_CALIBRATION_TAMPERED to "anchor calibration anomaly",
            Art.FLAG_WRITABLE_EXEC_MAPPING to "writable executable target",
            Art.FLAG_JIT_COMPILER_CONTRADICTION to "JIT compiler flag contradiction",
        )
        for ((flag, detail) in flagCases) {
            val rows = CardIntegrityAudit(worker, { flag }, { StackAuditResult(resolved = 1) }).inspect(listOf(javaClass)).block.rows
            assertEquals("Review", rows[0].value)
            assertEquals(detail, rows[0].detail)
        }
        val nativeStack = CardIntegrityAudit(
            worker,
            methods = { Art.FLAG_NONE },
            stack = { StackAuditResult(resolved = 2, unexpectedNativeFrames = 2) },
        ).inspect(listOf(javaClass))
        assertTrue(nativeStack.needsReview)
        assertEquals("Unexpected native frame", nativeStack.block.rows[1].value)
        assertTrue(nativeStack.block.rows[1].detail.orEmpty().contains("2 unexpected native frames"))
    }

    @Test
    fun `probe errors isolate failures without swallowing cancellation`() = runTest {
        val worker = StandardTestDispatcher(testScheduler)
        val linkErr = CardIntegrityAudit(worker, { throw UnsatisfiedLinkError() }, { StackAuditResult(foreign = 1) })
            .inspect(listOf(javaClass))
        assertEquals(listOf("Unavailable", "Resolution outside loader chain"), linkErr.block.rows.map { it.value })
        assertTrue(linkErr.needsReview)

        val restricted = CardIntegrityAudit(worker, { Art.FLAG_UNSUPPORTED }, { throw SecurityException() })
            .inspect(listOf(javaClass))
        assertEquals(listOf("Unsupported runtime or layout", "Access restricted"), restricted.block.rows.map { it.value })
        assertFalse(restricted.needsReview)

        var stackCalled = false
        val cancelled = runCatching {
            CardIntegrityAudit(worker, { throw CancellationException("cancelled") }, {
                stackCalled = true
                StackAuditResult()
            }).inspect(listOf(javaClass))
        }
        assertTrue(cancelled.exceptionOrNull() is CancellationException)
        assertFalse(stackCalled)
    }
}
