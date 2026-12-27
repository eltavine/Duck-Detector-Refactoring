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

package com.eltavine.duckdetector.features.tee.data.verification.keystore

import com.eltavine.duckdetector.features.tee.data.verification.keystore.OperationReply.Accepted
import com.eltavine.duckdetector.features.tee.data.verification.keystore.OperationReply.Rejected
import com.eltavine.duckdetector.features.tee.data.verification.keystore.OperationReply.Unavailable
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OperationPathChecksTest {
    private class Script(vararg replies: OperationReply) : ErrorPathOperation {
        private val responses = replies.iterator()
        val calls = mutableListOf<String>()

        override fun updateAad(input: ByteArray): OperationReply {
            assertTrue(input.isNotEmpty())
            calls.add("AAD")
            return responses.next()
        }

        override fun update(input: ByteArray): OperationReply {
            calls.add("update(${input.size})")
            return responses.next()
        }

        override fun abort(): OperationReply {
            calls.add("abort")
            return responses.next()
        }
    }

    @Test
    fun signingAadDistinguishesAcceptanceFromRejectionsAndUnavailableCalls() {
        assertEquals(false, checkSigningAad(Script(Accepted)).matched)
        assertEquals(true, checkSigningAad(Script(Rejected(-40))).matched)
        assertEquals(true, checkSigningAad(Script(Rejected(-76))).matched)
        assertNull(checkSigningAad(Script(Rejected(-28))).matched)
        assertNull(checkSigningAad(Script(Rejected(19))).matched)
        assertNull(checkSigningAad(Script(Unavailable("denied"))).matched)
    }

    @Test
    fun oversizedInputRequiresTheKeystoreResponseCode() {
        val script = Script(Rejected(21))
        assertEquals(true, checkOversizedUpdate(script).matched)
        assertEquals(listOf("update(32769)"), script.calls)
        assertEquals(false, checkOversizedUpdate(Script(Accepted)).matched)
        for (reply in listOf(Rejected(-21), Rejected(-28), Rejected(19), Unavailable("transport"))) {
            assertNull(checkOversizedUpdate(Script(reply)).matched)
        }
    }

    @Test
    fun abortFailureCannotEstablishWhatHappenedToTheHandle() {
        for (reply in listOf(Rejected(-28), Rejected(19), Unavailable("permission"))) {
            val script = Script(reply)
            assertNull(checkUpdateAfterAbort(script).matched)
            assertEquals(listOf("abort"), script.calls)
        }
    }

    @Test
    fun updateAfterSuccessfulAbortRequiresAnInvalidHandle() {
        assertEquals(true, checkUpdateAfterAbort(Script(Accepted, Rejected(-28))).matched)
        assertEquals(false, checkUpdateAfterAbort(Script(Accepted, Accepted)).matched)
        assertNull(checkUpdateAfterAbort(Script(Accepted, Rejected(-40))).matched)
        assertNull(checkUpdateAfterAbort(Script(Accepted, Unavailable("transport"))).matched)
    }

    @Test
    fun gcmFollowsTheVtsOrderOnOneOperation() {
        val script = Script(Accepted, Accepted, Rejected(-40), Rejected(-28))
        val result = checkGcmAadOrder(script)
        assertEquals(GcmAadOrder.ENFORCED, result.order)
        assertEquals(listOf("AAD", "update(36)", "AAD", "abort"), script.calls)
        assertTrue(result.detail.contains("-40"))
        assertTrue(result.detail.contains("-28"))
    }

    @Test
    fun missingPositiveControlStopsTheGcmCheck() {
        for (reply in listOf(Rejected(-40), Rejected(-28), Rejected(19), Unavailable("denied"))) {
            assertEquals(GcmAadOrder.INCONCLUSIVE, checkGcmAadOrder(Script(reply)).order)
            assertEquals(GcmAadOrder.INCONCLUSIVE, checkGcmAadOrder(Script(Accepted, reply)).order)
        }
    }

    @Test
    fun unrelatedErrorsCannotPassOrFailGcm() {
        for (reply in listOf(Rejected(-28), Rejected(-38), Rejected(19), Unavailable("timeout"))) {
            assertEquals(GcmAadOrder.INCONCLUSIVE, checkGcmAadOrder(Script(Accepted, Accepted, reply)).order)
        }
        for (reply in listOf(Rejected(-40), Rejected(19), Unavailable("timeout"))) {
            val script = Script(Accepted, Accepted, Rejected(-40), reply)
            assertEquals(GcmAadOrder.INCONCLUSIVE, checkGcmAadOrder(script).order)
        }
    }

    @Test
    fun lateAadSuccessAndSuccessfulAbortAfterInvalidTagAreDistinctDivergences() {
        assertEquals(GcmAadOrder.LATE_AAD_ACCEPTED, checkGcmAadOrder(Script(Accepted, Accepted, Accepted)).order)
        val script = Script(Accepted, Accepted, Rejected(-40), Accepted)
        assertEquals(GcmAadOrder.ABORT_ACCEPTED_AFTER_INVALID_TAG, checkGcmAadOrder(script).order)
    }
}
