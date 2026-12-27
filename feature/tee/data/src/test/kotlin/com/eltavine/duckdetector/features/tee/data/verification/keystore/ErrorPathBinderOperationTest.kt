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

import java.util.concurrent.CancellationException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ErrorPathBinderOperationTest {
    // Method signatures match the hidden operation interface used by Keystore2PrivateOperations.
    class Handle(
        private val aadFailure: Throwable? = null,
        private val updateFailure: Throwable? = null,
    ) {
        var aborts = 0

        fun abort() {
            aborts++
        }

        fun updateAad(input: ByteArray) {
            require(input.isNotEmpty())
            aadFailure?.let { throw it }
        }

        fun update(input: ByteArray): ByteArray? {
            require(input.isNotEmpty())
            updateFailure?.let { throw it }
            return null
        }
    }

    private fun wrap(handle: Handle) = ErrorPathBinderOperation(Keystore2PrivateBinderClient(), handle)

    @Test
    fun successfulLateAadStillClosesTheHandle() {
        val handle = Handle()
        assertEquals(GcmAadOrder.LATE_AAD_ACCEPTED, wrap(handle).use(::checkGcmAadOrder).order)
        assertEquals(1, handle.aborts)
    }

    @Test
    fun deniedAadCannotBeScoredAsRejectionAndStillReleasesTheHandle() {
        val handle = Handle(aadFailure = SecurityException("denied"))
        val result = wrap(handle).use(::checkSigningAad)
        assertNull(result.matched)
        assertTrue(result.detail.contains("denied"))
        assertEquals(1, handle.aborts)
    }

    @Test
    fun successfulPostAbortUpdateTriggersAnotherCleanupAttempt() {
        val handle = Handle()
        assertEquals(false, wrap(handle).use(::checkUpdateAfterAbort).matched)
        assertEquals(2, handle.aborts)
    }

    @Test
    fun failedPostAbortCallDoesNotTriggerRedundantAbort() {
        val handle = Handle(updateFailure = SecurityException("blocked"))
        assertNull(wrap(handle).use(::checkUpdateAfterAbort).matched)
        assertEquals(1, handle.aborts)
    }

    @Test
    fun cancellationDuringReflectedCallPropagatesAfterCleanup() {
        val handle = Handle(updateFailure = CancellationException("cancelled"))
        assertThrows(CancellationException::class.java) {
            wrap(handle).use(::checkGcmAadOrder)
        }
        assertEquals(1, handle.aborts)
    }
}
