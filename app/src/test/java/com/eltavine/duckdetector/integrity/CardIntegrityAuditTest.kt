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
    fun `the dashboard worker runs both blocking observations off the caller thread`() = runBlocking {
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
        val outcome = audit.inspect(listOf(javaClass, javaClass))
        val rows = outcome.reportBlock.rows
        assertEquals("No indicators observed", rows[0].value)
        assertEquals("No loader mismatch observed", rows[1].value)
        assertEquals(Art.FLAG_NONE, outcome.artFlags)
        assertFalse(outcome.hasArtObservation)
        assertFalse(outcome.hasStackMismatch)
        assertFalse(outcome.hasStackInconclusive)
        assertEquals(
            listOf(javaClass, CardIntegrityAudit::class.java, StackIntegrityGuard::class.java),
            auditedClasses,
        )
    }

    @Test
    fun `empty and truncated snapshots are never exported as complete`() = runTest {
        val worker = StandardTestDispatcher(testScheduler)
        val empty = CardIntegrityAudit(worker, { Art.FLAG_NONE }, { StackAuditResult() })
            .inspect(listOf(javaClass))
        assertEquals("No eligible frames", empty.reportBlock.rows.last().value)
        assertFalse(empty.hasStackInconclusive)

        val limited = CardIntegrityAudit(worker, { Art.FLAG_NONE }, {
            StackAuditResult(resolved = 512, truncated = true)
        }).inspect(listOf(javaClass))
        assertEquals("Inconclusive", limited.reportBlock.rows.last().value)
        assertTrue(limited.reportBlock.rows.last().detail.orEmpty().contains("Sampling limit reached"))
        assertTrue(limited.hasStackInconclusive)
        assertFalse(limited.hasStackMismatch)
    }

    @Test
    fun `observations beat partial coverage flag and incomplete stack stays inconclusive`() = runTest {
        val flags = Art.FLAG_PARTIAL or Art.FLAG_UNEXPECTED_NATIVE
        val audit = CardIntegrityAudit(
            StandardTestDispatcher(testScheduler),
            methods = { flags },
            stack = { StackAuditResult(unresolved = 2, emptyStacks = 1) },
        )
        val outcome = audit.inspect(listOf(javaClass))
        val rows = outcome.reportBlock.rows
        assertEquals("Review (partial coverage)", rows[0].value)
        assertEquals("unexpected native modifier", rows[0].detail)
        assertEquals(flags, outcome.artFlags)
        assertTrue(outcome.hasArtObservation)
        assertEquals("Inconclusive", rows[1].value)
        assertTrue(rows[1].detail.orEmpty().contains("2 unresolved"))
        assertFalse(outcome.hasStackMismatch)
        assertTrue(outcome.hasStackInconclusive)
    }

    @Test
    fun `new ART integrity flags map to typed observations and review coverage`() = runTest {
        val worker = StandardTestDispatcher(testScheduler)
        val cases = listOf(
            Art.FLAG_DECLARING_CLASS_MISMATCH to "declaring class mismatch",
            Art.FLAG_CALIBRATION_TAMPERED to "anchor calibration anomaly",
            Art.FLAG_WRITABLE_EXEC_MAPPING to "writable executable target",
            Art.FLAG_JIT_COMPILER_CONTRADICTION to "JIT compiler flag contradiction",
        )
        for ((flag, expectedDetail) in cases) {
            val outcome = CardIntegrityAudit(
                worker,
                methods = { flag },
                stack = { StackAuditResult(resolved = 1) },
            ).inspect(listOf(javaClass))
            assertEquals("Review", outcome.reportBlock.rows[0].value)
            assertEquals(expectedDetail, outcome.reportBlock.rows[0].detail)
            assertEquals(flag, outcome.artFlags)
            assertTrue(outcome.hasArtObservation)
        }
    }

    @Test
    fun `unexpected native frames mark stack mismatch without leaking frame names`() = runTest {
        val worker = StandardTestDispatcher(testScheduler)
        val nativeOnly = CardIntegrityAudit(
            worker,
            methods = { Art.FLAG_NONE },
            stack = { StackAuditResult(resolved = 3, unexpectedNativeFrames = 2) },
        ).inspect(listOf(javaClass))
        assertTrue(nativeOnly.hasStackMismatch)
        assertFalse(nativeOnly.hasStackInconclusive)
        assertEquals("Unexpected native frame", nativeOnly.reportBlock.rows[1].value)
        assertTrue(nativeOnly.reportBlock.rows[1].detail.orEmpty().contains("2 unexpected native frames"))

        val combined = CardIntegrityAudit(
            worker,
            methods = { Art.FLAG_NONE },
            stack = { StackAuditResult(resolved = 1, foreign = 1, unexpectedNativeFrames = 1) },
        ).inspect(listOf(javaClass))
        assertTrue(combined.hasStackMismatch)
        assertEquals(
            "Resolution outside loader chain and unexpected native frame",
            combined.reportBlock.rows[1].value,
        )
    }

    @Test
    fun `access errors and unavailable native code do not hide the other observation`() = runTest {
        val audit = CardIntegrityAudit(
            StandardTestDispatcher(testScheduler),
            methods = { throw UnsatisfiedLinkError() },
            stack = { StackAuditResult(foreign = 1) },
        )
        val outcome = audit.inspect(listOf(javaClass))
        val rows = outcome.reportBlock.rows
        assertEquals("Unavailable", rows[0].value)
        assertEquals("Resolution outside loader chain", rows[1].value)
        assertEquals(Art.FLAG_UNAVAILABLE, outcome.artFlags)
        assertFalse(outcome.hasArtObservation)
        assertTrue(outcome.hasStackMismatch)

        val restricted = CardIntegrityAudit(
            StandardTestDispatcher(testScheduler),
            methods = { Art.FLAG_UNSUPPORTED },
            stack = { throw SecurityException() },
        ).inspect(listOf(javaClass))
        assertEquals(
            listOf("Unsupported runtime or layout", "Access restricted"),
            restricted.reportBlock.rows.map { it.value },
        )
        assertFalse(restricted.hasArtObservation)
        assertFalse(restricted.hasStackMismatch)
        assertTrue(restricted.hasStackInconclusive)
    }

    @Test
    fun `cancellation is propagated before the second probe`() = runTest {
        var stackCalled = false
        val audit = CardIntegrityAudit(
            StandardTestDispatcher(testScheduler),
            methods = { throw CancellationException("cancelled") },
            stack = {
                stackCalled = true
                StackAuditResult()
            },
        )
        val result = runCatching { audit.inspect(listOf(javaClass)) }
        assertTrue(result.exceptionOrNull() is CancellationException)
        assertFalse(stackCalled)
    }
}
