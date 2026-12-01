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

package com.eltavine.duckdetector.core.scan

import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Serializes timing-sensitive phases against participating scans, without serializing
 * ordinary scans against one another. A writer closes admission before draining readers.
 */
public object ScanExecutionGate {
    private val admission = Mutex()
    private val room = Mutex()
    private val readersLock = Mutex()
    private var readers = 0

    // A shared scan owns one permit along its sequential collection path.
    // An exclusive phase temporarily surrenders it; retaining it would deadlock
    // while waiting for the writer to drain the reader set.
    private class SharedPermit : AbstractCoroutineContextElement(Key) {
        companion object Key : CoroutineContext.Key<SharedPermit>
        var held = false
    }

    private suspend fun acquire(permit: SharedPermit) {
        admission.withLock {
            readersLock.withLock {
                if (readers == 0) room.lock()
                readers++
                permit.held = true
            }
        }
    }

    private suspend fun release(permit: SharedPermit) {
        withContext(NonCancellable) {
            readersLock.withLock {
                check(permit.held)
                permit.held = false
                readers--
                if (readers == 0) room.unlock()
            }
        }
    }

    /** Runs a scan as a reader. Nested sequential scan entry points reuse its permit. */
    public suspend fun <T> shared(block: suspend () -> T): T {
        if (coroutineContext[SharedPermit]?.held == true) return block()
        val permit = SharedPermit()
        acquire(permit)
        try {
            return withContext(permit) { block() }
        } finally {
            if (permit.held) release(permit)
        }
    }

    /**
     * Runs just one timing phase exclusively, then rejoins ordinary scan admission.
     * Call from the scan's sequential collection path, not concurrently from child coroutines.
     */
    public suspend fun <T> exclusivePhase(block: suspend () -> T): T {
        val permit = coroutineContext[SharedPermit]?.takeIf { it.held }
        if (permit != null) release(permit)
        try {
            return admission.withLock { room.withLock { block() } }
        } finally {
            // Cancellable acquisition: if the owner was cancelled, the outer shared
            // scope has no permit left to release. Never hold the writer while rejoining.
            if (permit != null) acquire(permit)
        }
    }

    internal suspend fun <T> run(exclusive: Boolean, block: suspend () -> T): T =
        if (exclusive) exclusivePhase(block) else shared(block)
}
