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

package com.eltavine.duckdetector.core.platform

import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

/** A synchronous Binder transaction cannot be interrupted by a caller deadline.
 * Keep one in-flight worker and do not issue subsequent transactions after expiry. */
public class BoundedBinderCall<T>(
    private val unavailable: (String) -> T,
    private val timeoutMillis: Long = 1500L,
) {
    private val busy = AtomicBoolean(false)

    public fun run(block: (expired: () -> Boolean) -> T): T {
        val cancelled = AtomicBoolean(false)
        if (!busy.compareAndSet(false, true)) return unavailable(BUSY_REASON)
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
        val task = try {
            val expired = { cancelled.get() || System.nanoTime() - deadline >= 0 }
            FutureTask {
                try {
                    block(expired)
                } catch (e: Exception) {
                    unavailable(PlatformFailureName.of(e))
                } finally {
                    busy.set(false)
                }
            }.also { Thread(it, "duck-binder-observation").apply { isDaemon = true }.start() }
        } catch (e: Throwable) {
            // No worker was started: release the reservation even on a VM Error.
            // Do not swallow fatal errors or release a running worker on timeout.
            busy.set(false)
            if (e !is Exception) throw e
            return unavailable(PlatformFailureName.of(e))
        }
        return try {
            task.get(timeoutMillis, TimeUnit.MILLISECONDS)
        } catch (_: TimeoutException) {
            cancelled.set(true)
            unavailable(DEADLINE_EXCEEDED_REASON)
        } catch (e: Exception) {
            cancelled.set(true)
            if (e is InterruptedException) Thread.currentThread().interrupt()
            unavailable(PlatformFailureName.of(e))
        }
    }

    public companion object {
        /** The single in-flight worker has not finished; no second Binder call is issued. */
        public const val BUSY_REASON: String = "Previous Binder call is still running"
        /** The caller deadline elapsed; the in-flight call is not replaced. */
        public const val DEADLINE_EXCEEDED_REASON: String =
            "Binder deadline exceeded; no replacement worker started"
    }
}
