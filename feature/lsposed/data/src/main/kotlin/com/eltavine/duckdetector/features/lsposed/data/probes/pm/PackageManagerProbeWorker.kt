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
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerStage
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

internal class PackageManagerProbeExpiry {
    private val expired = AtomicBoolean(false)
    private val stage = AtomicReference<LSPosedPackageManagerStage?>(null)

    fun enter(next: LSPosedPackageManagerStage) {
        stage.set(next)
        checkActive()
    }

    fun checkActive() {
        if (expired.get()) throw CancellationException("Package Manager probe expired.")
    }

    fun markExpired() {
        expired.set(true)
    }

    fun isExpired(): Boolean = expired.get()

    fun currentStage(): LSPosedPackageManagerStage? = stage.get()
}

internal class PackageManagerProbeWorker(
    private val dispatcher: CoroutineDispatcher,
    private val inFlight: AtomicBoolean = AtomicBoolean(false),
) {
    suspend fun run(
        timeoutMillis: Long,
        block: suspend (PackageManagerProbeExpiry) -> LSPosedPackageManagerObservation,
    ): LSPosedPackageManagerObservation {
        if (!inFlight.compareAndSet(false, true)) {
            return PackageManagerProbePolicy.unavailable("A previous Package Manager probe is still running.")
        }
        val expiry = PackageManagerProbeExpiry()
        val result = CompletableDeferred<LSPosedPackageManagerObservation>()
        val scope = CoroutineScope(SupervisorJob() + dispatcher)
        val worker = scope.launch {
            try {
                if (expiry.isExpired()) return@launch
                val observation = block(expiry)
                if (!expiry.isExpired()) result.complete(observation)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Throwable) {
                if (!expiry.isExpired()) {
                    result.complete(
                        PackageManagerProbePolicy.unavailable(
                            failure.message,
                            expiry.currentStage(),
                        ),
                    )
                }
            }
        }
        worker.invokeOnCompletion {
            inFlight.set(false)
            scope.cancel()
        }
        return try {
            withTimeoutOrNull(timeoutMillis) { result.await() } ?: expire(expiry, worker)
        } catch (cancelled: CancellationException) {
            expire(expiry, worker)
            throw cancelled
        }
    }

    private fun expire(
        expiry: PackageManagerProbeExpiry,
        worker: Job,
    ): LSPosedPackageManagerObservation {
        expiry.markExpired()
        worker.cancel()
        return PackageManagerProbePolicy.timedOut(expiry.currentStage())
    }
}
