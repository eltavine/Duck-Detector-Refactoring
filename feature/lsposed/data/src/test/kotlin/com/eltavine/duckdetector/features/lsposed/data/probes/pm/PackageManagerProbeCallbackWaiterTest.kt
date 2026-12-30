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

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerObservation
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerState
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class PackageManagerProbeCallbackWaiterTest {

    private val anomaly = LSPosedPackageManagerObservation(
        state = LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION,
        status = -1,
        callbackReceived = true,
    )

    @Test
    fun `callback result is returned and cleanup runs once`() = runTest {
        val cleanups = AtomicInteger(0)
        val result = PackageManagerProbeCallbackWaiter(
            timeoutMillis = 1_000L,
            start = { onResult ->
                onResult(anomaly)
                onResult(LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.CLEAN_REJECTED))
            },
            cleanup = { cleanups.incrementAndGet() },
        ).await()
        assertEquals(anomaly, result)
        assertEquals(1, cleanups.get())
    }

    @Test
    fun `missing callback times out and cleans up`() = runTest {
        val cleanups = AtomicInteger(0)
        val result = PackageManagerProbeCallbackWaiter(
            timeoutMillis = 100L,
            start = {},
            cleanup = { cleanups.incrementAndGet() },
        ).await()
        assertEquals(LSPosedPackageManagerState.TIMED_OUT, result.state)
        assertEquals(1, cleanups.get())
    }

    @Test
    fun `start failure propagates after cleanup`() = runTest {
        val cleanups = AtomicInteger(0)
        val waiter = PackageManagerProbeCallbackWaiter(
            timeoutMillis = 100L,
            start = { throw IOException("commit failed") },
            cleanup = { cleanups.incrementAndGet() },
        )
        var thrown: Throwable? = null
        try {
            waiter.await()
        } catch (failure: Throwable) {
            thrown = failure
        }
        assertTrue(thrown is IOException)
        assertEquals("commit failed", thrown?.message)
        assertEquals(1, cleanups.get())
    }

    @Test
    fun `cancellation cleans up without returning a result`() = runTest {
        val cleanups = AtomicInteger(0)
        var result: LSPosedPackageManagerObservation? = null
        val job = launch {
            result = PackageManagerProbeCallbackWaiter(
                timeoutMillis = 10_000L,
                start = {},
                cleanup = { cleanups.incrementAndGet() },
            ).await()
        }
        runCurrent()
        job.cancel()
        runCurrent()
        assertNull(result)
        assertEquals(1, cleanups.get())
    }
}
