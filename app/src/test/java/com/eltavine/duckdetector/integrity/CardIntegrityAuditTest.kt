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
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Test

class CardIntegrityAuditTest {
    @Test
    fun `the dashboard worker runs both blocking observations off the caller thread`() = runBlocking {
        val caller = Thread.currentThread()
        val audit = CardIntegrityAudit(
            methods = {
                assertNotSame(caller, Thread.currentThread())
                Art.FLAG_NONE
            },
            stack = {
                assertNotSame(caller, Thread.currentThread())
                StackAuditResult(resolved = 1)
            },
        )
        val rows = audit.inspect(javaClass).rows
        assertEquals("No indicators observed", rows[0].value)
        assertEquals("No loader mismatch observed", rows[1].value)
    }

    @Test
    fun `empty and truncated snapshots are never exported as complete`() = runTest {
        val worker = StandardTestDispatcher(testScheduler)
        val empty = CardIntegrityAudit(worker, { Art.FLAG_NONE }, { StackAuditResult() }).inspect(javaClass)
        assertEquals("No eligible frames", empty.rows.last().value)
        val limited = CardIntegrityAudit(worker, { Art.FLAG_NONE }, {
            StackAuditResult(resolved = 512, truncated = true)
        }).inspect(javaClass)
        assertEquals("Inconclusive", limited.rows.last().value)
        assertTrue(limited.rows.last().detail.orEmpty().contains("Sampling limit reached"))
    }

    @Test
    fun `partial evidence survives and incomplete stack coverage stays inconclusive`() = runTest {
        val audit = CardIntegrityAudit(
            StandardTestDispatcher(testScheduler),
            methods = { Art.FLAG_PARTIAL or Art.FLAG_UNEXPECTED_NATIVE },
            stack = { StackAuditResult(unresolved = 2, emptyStacks = 1) },
        )
        val rows = audit.inspect(javaClass).rows
        assertEquals("Partial coverage", rows[0].value)
        assertEquals("unexpected native modifier", rows[0].detail)
        assertEquals("Inconclusive", rows[1].value)
        assertTrue(rows[1].detail.orEmpty().contains("2 unresolved"))
    }

    @Test
    fun `access errors and unavailable native code do not hide the other observation`() = runTest {
        val audit = CardIntegrityAudit(
            StandardTestDispatcher(testScheduler),
            methods = { throw UnsatisfiedLinkError() },
            stack = { StackAuditResult(foreign = 1) },
        )
        val rows = audit.inspect(javaClass).rows
        assertEquals("Unavailable", rows[0].value)
        assertEquals("Resolution outside loader chain", rows[1].value)
        val restricted = CardIntegrityAudit(
            StandardTestDispatcher(testScheduler),
            methods = { Art.FLAG_UNSUPPORTED },
            stack = { throw SecurityException() },
        ).inspect(javaClass)
        assertEquals(listOf("Unsupported runtime or layout", "Access restricted"), restricted.rows.map { it.value })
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
        val result = runCatching { audit.inspect(javaClass) }
        assertTrue(result.exceptionOrNull() is CancellationException)
        assertEquals(false, stackCalled)
    }
}
