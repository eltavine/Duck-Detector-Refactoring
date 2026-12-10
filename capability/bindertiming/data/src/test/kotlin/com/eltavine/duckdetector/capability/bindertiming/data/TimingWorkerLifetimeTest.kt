/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.eltavine.duckdetector.capability.bindertiming.data

import com.eltavine.duckdetector.core.platform.BoundedBinderCall
import com.eltavine.duckdetector.core.platform.TimingWorkerGate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.FutureTask
import org.junit.Assert.*
import org.junit.Test

class TimingWorkerLifetimeTest {
    @Test fun timedOutWorkerRetainsAdmissionUntilItActuallyReturns() {
        val gate = TimingWorkerGate()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val finished = CountDownLatch(1)
        val first = BoundedBinderCall<String>({ "unavailable" }, 500)
        val second = BoundedBinderCall<String>({ "unavailable" }, 1000)
        val caller = FutureTask {
            first.run {
                try {
                    gate.run({ "busy" }) {
                        entered.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                        "done"
                    }
                } finally {
                    finished.countDown()
                }
            }
        }
        Thread(caller).apply { isDaemon = true }.start()
        try {
            assertTrue(entered.await(3, TimeUnit.SECONDS))
            assertEquals("unavailable", caller.get(3, TimeUnit.SECONDS))
            assertEquals("busy", second.run { gate.run({ "busy" }) { error("Overlapping timing work") } })
        } finally {
            release.countDown()
        }
        assertTrue(finished.await(3, TimeUnit.SECONDS))
        assertEquals("next", second.run { gate.run({ "busy" }) { "next" } })
    }

    @Test fun failedWorkerReleasesAdmission() {
        val gate = TimingWorkerGate()
        try {
            gate.run({ error("Unexpected busy") }) { throw IllegalStateException("fixture") }
            fail("Expected failure")
        } catch (_: IllegalStateException) {
            // The reservation belongs to the worker's finally block.
        }
        assertEquals("next", gate.run({ "busy" }) { "next" })
    }
}
