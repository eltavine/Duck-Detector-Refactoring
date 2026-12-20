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

import android.os.Debug

public data class ProcessDebuggerState(
    public val connected: Boolean,
    public val waiting: Boolean,
    public val connectedAvailable: Boolean = true,
    public val waitingAvailable: Boolean = true,
    public val connectedError: String? = null,
    public val waitingError: String? = null,
) {
    public val fullyAvailable: Boolean
        get() = connectedAvailable && waitingAvailable
}

/** Shared observation only; detector-specific handling stays in the caller. */
public object ProcessDebuggerStateProbe {
    public fun collect(): ProcessDebuggerState {
        var connected = false
        var connectedAvailable = true
        var connectedError: String? = null
        try {
            connected = Debug.isDebuggerConnected()
        } catch (failure: Exception) {
            connectedAvailable = false
            connectedError = failure.message ?: "unavailable"
        }

        var waiting = false
        var waitingAvailable = true
        var waitingError: String? = null
        try {
            waiting = Debug.waitingForDebugger()
        } catch (failure: Exception) {
            waitingAvailable = false
            waitingError = failure.message ?: "unavailable"
        }

        return ProcessDebuggerState(
            connected = connected,
            waiting = waiting,
            connectedAvailable = connectedAvailable,
            waitingAvailable = waitingAvailable,
            connectedError = connectedError,
            waitingError = waitingError,
        )
    }
}
