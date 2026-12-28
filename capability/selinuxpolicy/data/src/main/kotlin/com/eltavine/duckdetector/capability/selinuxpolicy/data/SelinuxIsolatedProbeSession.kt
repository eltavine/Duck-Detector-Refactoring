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

package com.eltavine.duckdetector.capability.selinuxpolicy.data

import android.content.ComponentName
import android.content.ServiceConnection
import android.os.IBinder
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Runs one isolated-service binding lifecycle. The synchronous Binder call runs on a dedicated
 * single-thread executor; a timed-out call may stay blocked there, but it never occupies a shared
 * coroutine dispatcher and later scans fail fast until that call returns.
 */
internal class SelinuxIsolatedProbeSession(
    private val bind: (ServiceConnection, Executor) -> Boolean,
    private val unbind: (ServiceConnection) -> Unit,
    private val call: (IBinder) -> String,
    private val callbackExecutor: Executor,
    private val probeExecutor: Executor,
    private val probeInFlight: AtomicBoolean,
    private val timeoutMs: Long,
    private val bindAttempts: Int,
) {

    suspend fun collect(): SelinuxIsolatedProbeSnapshot =
        withTimeoutOrNull(timeoutMs) {
            performRemoteCall()
        } ?: failure("SELinux isolated probe timed out.")

    private suspend fun performRemoteCall(): SelinuxIsolatedProbeSnapshot {
        repeat(bindAttempts) {
            bindOnce()?.let { result -> return result }
        }
        return failure("The system stopped the isolated probe service before it connected, on both attempts.")
    }

    // Null when the binding died before the isolated service connected, so the caller can bind once more.
    private suspend fun bindOnce(): SelinuxIsolatedProbeSnapshot? =
        suspendCancellableCoroutine { continuation ->
            val bindAttemptFinished = AtomicBoolean(false)
            val boundSuccessfully = AtomicBoolean(false)
            val cleanupRequested = AtomicBoolean(false)
            val unbindAttempted = AtomicBoolean(false)
            val completionAttempted = AtomicBoolean(false)
            val connected = AtomicBoolean(false)
            lateinit var connection: ServiceConnection

            fun requestCleanup() {
                cleanupRequested.set(true)
                if (bindAttemptFinished.get() &&
                    boundSuccessfully.get() &&
                    unbindAttempted.compareAndSet(false, true)
                ) {
                    runCatching { unbind(connection) }
                }
            }

            fun finish(result: SelinuxIsolatedProbeSnapshot?) {
                requestCleanup()
                if (completionAttempted.compareAndSet(false, true)) {
                    continuation.resume(result)
                }
            }

            connection = object : ServiceConnection {
                override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                    connected.set(true)
                    if (service == null) {
                        finish(failure("The isolated probe service returned a null Binder."))
                        return
                    }
                    if (!probeInFlight.compareAndSet(false, true)) {
                        finish(failure("A previous isolated probe Binder call is still in flight."))
                        return
                    }
                    try {
                        probeExecutor.execute {
                            try {
                                val raw = call(service)
                                finish(parseIsolatedProbeResponse(raw))
                            } catch (throwable: Throwable) {
                                finish(failure(throwable.message ?: "Isolated probe Binder call failed."))
                            } finally {
                                probeInFlight.set(false)
                            }
                        }
                    } catch (_: RejectedExecutionException) {
                        probeInFlight.set(false)
                        finish(failure("The isolated probe executor rejected the call."))
                    }
                }

                override fun onNullBinding(name: ComponentName?) {
                    finish(failure("The isolated probe service returned a null binding."))
                }

                override fun onBindingDied(name: ComponentName?) {
                    finish(
                        if (connected.get()) {
                            failure("The isolated probe binding died before it answered.")
                        } else {
                            null
                        },
                    )
                }

                override fun onServiceDisconnected(name: ComponentName?) = Unit
            }

            continuation.invokeOnCancellation { requestCleanup() }
            if (!continuation.isActive) return@suspendCancellableCoroutine

            val bound = runCatching { bind(connection, callbackExecutor) }.getOrDefault(false)
            boundSuccessfully.set(bound)
            bindAttemptFinished.set(true)
            if (cleanupRequested.get()) requestCleanup()
            if (!bound) {
                finish(failure("The isolated probe service could not be bound."))
            }
        }

    private fun failure(reason: String): SelinuxIsolatedProbeSnapshot =
        SelinuxIsolatedProbeSnapshot(reason = reason)
}
