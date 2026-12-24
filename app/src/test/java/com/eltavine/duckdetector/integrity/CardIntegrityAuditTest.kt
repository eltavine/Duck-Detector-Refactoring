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

import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.native.NativeArtMethodIntegrityBridge as Art
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CardIntegrityAuditTest {
    private class ModelA
    private class ModelB
    private class SharedPipelineA

    private fun cleanScoped(shared: Int = Art.FLAG_NONE, card: Int = Art.FLAG_NONE) =
        Art.ScopedArtAuditFlags(sharedFlags = shared, targetFlags = card)

    @Test
    fun `the dashboard worker runs off the caller thread and keeps card and shared classes separate`() = runBlocking {
        val caller = Thread.currentThread()
        var auditedCards: List<Class<*>> = emptyList()
        var auditedShared: List<Class<*>> = emptyList()
        val audit = CardIntegrityAudit(
            scopedMethods = { cards, shared ->
                assertNotSame(caller, Thread.currentThread())
                auditedCards = cards.toList()
                auditedShared = shared.toList()
                cleanScoped()
            },
            stack = {
                assertNotSame(caller, Thread.currentThread())
                StackAuditResult(resolved = 1, sharedLibrary = 2)
            },
        )
        val result = audit.inspect(listOf(ModelA::class.java, ModelA::class.java), listOf(SharedPipelineA::class.java))
        assertEquals(listOf("No indicators observed"), result.block.rows.map { it.value })
        assertFalse(result.needsReview)
        assertEquals(listOf("No indicators observed", "No loader mismatch observed"), result.sharedReport?.block?.rows?.map { it.value })
        assertFalse(result.sharedNeedsReview)
        assertTrue(result.sharedReport?.block?.rows?.get(1)?.detail.orEmpty().contains("2 shared-library"))
        assertEquals(listOf(ModelA::class.java), auditedCards)
        assertEquals(
            listOf(SharedPipelineA::class.java, CardIntegrityAudit::class.java, StackIntegrityGuard::class.java),
            auditedShared,
        )
    }

    @Test
    fun `observations beat partial coverage flag and unverified outside stack stays inconclusive`() = runTest {
        val flags = Art.FLAG_PARTIAL or Art.FLAG_UNEXPECTED_NATIVE
        val result = CardIntegrityAudit(
            StandardTestDispatcher(testScheduler),
            scopedMethods = { _, _ -> cleanScoped(shared = flags, card = Art.FLAG_NONE) },
            stack = { StackAuditResult(unverifiedOutside = 1, unresolved = 2, emptyStacks = 1, truncated = true) },
        ).inspect(listOf(ModelA::class.java), emptyList())
        assertFalse(result.needsReview)
        assertTrue(result.sharedNeedsReview)
        val sharedRows = requireNotNull(result.sharedReport?.block).rows
        assertEquals("Review (partial coverage)", sharedRows[0].value)
        assertEquals("unexpected native modifier", sharedRows[0].detail)
        assertEquals("Inconclusive", sharedRows[1].value)
        assertTrue(sharedRows[1].detail.orEmpty().contains("1 unverified outside"))
        assertTrue(sharedRows[1].detail.orEmpty().contains("Sampling limit reached"))

        val unverifiedOnly = CardIntegrityAudit(
            StandardTestDispatcher(testScheduler),
            scopedMethods = { _, _ -> cleanScoped() },
            stack = { StackAuditResult(unverifiedOutside = 1) },
        ).inspect(listOf(ModelA::class.java), emptyList())
        assertFalse(unverifiedOnly.sharedNeedsReview)
        assertEquals("Inconclusive", unverifiedOnly.sharedReport?.block?.rows?.get(1)?.value)
    }

    @Test
    fun `two cards in one ScanEpoch isolate shared-only and model-only observations`() = runTest {
        val worker = StandardTestDispatcher(testScheduler)
        val epoch = ScanEpoch.begin(100_000_001L)
        var stackCalls = 0
        val sharedOnlyAudit = CardIntegrityAudit(
            worker = worker,
            scopedMethods = { _, _ -> cleanScoped(shared = Art.FLAG_UNEXPECTED_NATIVE, card = Art.FLAG_NONE) },
            stack = {
                stackCalls++
                StackAuditResult(resolved = 2)
            },
        )
        val firstShared = withContext(epoch) { sharedOnlyAudit.inspect(listOf(ModelA::class.java), listOf(SharedPipelineA::class.java)) }
        val secondShared = withContext(epoch) { sharedOnlyAudit.inspect(listOf(ModelB::class.java), listOf(SharedPipelineA::class.java)) }
        assertEquals(1, stackCalls)
        assertFalse(firstShared.needsReview)
        assertFalse(secondShared.needsReview)
        assertTrue(firstShared.sharedNeedsReview)
        assertTrue(secondShared.sharedNeedsReview)

        val modelOnlyAudit = CardIntegrityAudit(
            worker = worker,
            scopedMethods = { cards, _ ->
                val cardFlag = if (cards.single() == ModelA::class.java) Art.FLAG_WRITABLE_EXEC_MAPPING else Art.FLAG_NONE
                cleanScoped(shared = Art.FLAG_NONE, card = cardFlag)
            },
            stack = { StackAuditResult(resolved = 2) },
        )
        val cardA = withContext(epoch) { modelOnlyAudit.inspect(listOf(ModelA::class.java), emptyList()) }
        val cardB = withContext(epoch) { modelOnlyAudit.inspect(listOf(ModelB::class.java), emptyList()) }
        assertTrue(cardA.needsReview)
        assertEquals("writable executable target", cardA.block.rows.single().detail)
        assertFalse(cardB.needsReview)
        assertFalse(cardA.sharedNeedsReview)
        assertFalse(cardB.sharedNeedsReview)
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
            val rows = CardIntegrityAudit(worker, { _, _ -> cleanScoped(card = flag) }, { StackAuditResult(resolved = 1) })
                .inspect(listOf(ModelA::class.java), emptyList()).block.rows
            assertEquals("Review", rows[0].value)
            assertEquals(detail, rows[0].detail)
        }
        val nativeStack = CardIntegrityAudit(
            worker,
            scopedMethods = { _, _ -> cleanScoped() },
            stack = { StackAuditResult(resolved = 2, unexpectedNativeFrames = 2) },
        ).inspect(listOf(ModelA::class.java), emptyList())
        assertFalse(nativeStack.needsReview)
        assertTrue(nativeStack.sharedNeedsReview)
        assertEquals("Unexpected native frame", nativeStack.sharedReport?.block?.rows?.get(1)?.value)
        assertTrue(nativeStack.sharedReport?.block?.rows?.get(1)?.detail.orEmpty().contains("2 unexpected native frames"))
    }

    @Test
    fun `probe errors isolate failures without poisoning cache or swallowing cancellation`() = runTest {
        val worker = StandardTestDispatcher(testScheduler)
        val epoch = ScanEpoch.begin(200_000_001L)
        val linkErr = CardIntegrityAudit(worker, { _, _ -> throw UnsatisfiedLinkError() }, { StackAuditResult(foreign = 1) })
        val firstFail = withContext(epoch) { linkErr.inspect(listOf(ModelA::class.java), emptyList()) }
        assertEquals("Unavailable", firstFail.block.rows.single().value)
        assertEquals(listOf("Unavailable", "Resolution outside loader chain"), firstFail.sharedReport?.block?.rows?.map { it.value })
        assertFalse(firstFail.needsReview)
        assertTrue(firstFail.sharedNeedsReview)

        val restricted = CardIntegrityAudit(
            worker,
            { _, _ -> cleanScoped(shared = Art.FLAG_UNSUPPORTED, card = Art.FLAG_UNSUPPORTED) },
            { throw SecurityException() },
        ).inspect(listOf(ModelA::class.java), emptyList())
        assertEquals("Unsupported runtime or layout", restricted.block.rows.single().value)
        assertEquals(listOf("Unsupported runtime or layout", "Access restricted"), restricted.sharedReport?.block?.rows?.map { it.value })
        assertFalse(restricted.needsReview)
        assertFalse(restricted.sharedNeedsReview)

        var stackCalled = false
        val cancelled = runCatching {
            CardIntegrityAudit(worker, { _, _ -> throw CancellationException("cancelled") }, {
                stackCalled = true
                StackAuditResult()
            }).inspect(listOf(ModelA::class.java), emptyList())
        }
        assertTrue(cancelled.exceptionOrNull() is CancellationException)
        assertFalse(stackCalled)

        // A failed first card must not poison the epoch cache with FLAG_NONE on a later card.
        var call = 0
        val retryAudit = CardIntegrityAudit(
            worker,
            scopedMethods = { _, shared ->
                if (++call == 1) throw UnsatisfiedLinkError()
                assertTrue(shared.isNotEmpty())
                cleanScoped(shared = Art.FLAG_NONE, card = Art.FLAG_NONE)
            },
            stack = { StackAuditResult(resolved = 1) },
        )
        val failed = withContext(epoch) { retryAudit.inspect(listOf(ModelA::class.java), listOf(SharedPipelineA::class.java)) }
        assertEquals("Unavailable", failed.sharedReport?.block?.rows?.first()?.value)
        val recovered = withContext(epoch) { retryAudit.inspect(listOf(ModelB::class.java), listOf(SharedPipelineA::class.java)) }
        assertNotNull(recovered.sharedReport?.block)
        assertNull(failed.sharedReport?.block?.rows?.first()?.detail)
        assertEquals("No indicators observed", recovered.sharedReport?.block?.rows?.first()?.value)
    }
}
