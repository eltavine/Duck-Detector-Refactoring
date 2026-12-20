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

package com.eltavine.duckdetector.capability.helperprocess.data.startup

import com.eltavine.duckdetector.core.evidence.ScanEpoch
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class StartupIoBatchesTest {
    @Test fun `instances belong to three distinct bands and contain only the expected suffix`() {
        val names = startupInstances()
        assertEquals(3, names.size)
        assertTrue(names.all { it.isStartupInstance() })
        assertTrue(names.map { it.length }.sorted().zip(listOf(5..10, 18..24, 35..46)).all { (n, band) -> n in band })
        for (bad in listOf("", "xxxx", "xxxxxx:", "xxxxx:xxxxx", "xxxxxX", "x".repeat(11), "x".repeat(47))) {
            assertFalse(bad.isStartupInstance())
        }
    }

    @Test fun `expected name uses bound class and instance bytes only on the isolated side`() {
        val packageName = "example"
        val ordinary = "example:duck_startup_normal"
        val isolated = "example:duck_startup_isolated:example.Service:xxxxx"
        assertEquals(ordinary.length, expectedNameBytes(packageName, "example.Service", null))
        assertEquals(isolated.length, expectedNameBytes(packageName, "example.Service", "xxxxx"))
        assertEquals(isolated.length + 1, expectedNameBytes(packageName, "example.Servicé", "xxxxx"))
        assertEquals(isolated.length - 14, expectedNameBytes(packageName, "a", "xxxxx"))
    }

    @Test fun `concurrent consumers share one sample including failure and other epochs wait`() = runBlocking {
        val batches = StartupIoBatches()
        val scan = ScanEpoch.begin(1L)
        val release = CompletableDeferred<Unit>()
        val sample = StartupIoSample(error = "timeout")
        val leader = async(start = CoroutineStart.UNDISPATCHED) {
            batches.collect(scan) {
                release.await()
                sample
            }
        }
        val follower = async { batches.collect(scan) { error("duplicate sample") } }
        val other = async { batches.collect(ScanEpoch.begin(1L)) { StartupIoSample(kernel = "other") } }
        yield()
        assertFalse(follower.isCompleted)
        assertFalse(other.isCompleted)
        release.complete(Unit)
        assertSame(sample, leader.await())
        assertSame(sample, follower.await())
        assertEquals("other", other.await().kernel)
        assertSame(sample, batches.collect(scan) { error("lost sample") })
    }

    @Test fun `cancelled leader releases the slot without caching partial work`() = runBlocking {
        val batches = StartupIoBatches()
        val scan = ScanEpoch.begin(2L)
        val leader = async(start = CoroutineStart.UNDISPATCHED) {
            batches.collect(scan) { CompletableDeferred<StartupIoSample>().await() }
        }
        leader.cancelAndJoin()
        val fresh = StartupIoSample(kernel = "retry")
        assertSame(fresh, batches.collect(scan) { fresh })
    }
}
