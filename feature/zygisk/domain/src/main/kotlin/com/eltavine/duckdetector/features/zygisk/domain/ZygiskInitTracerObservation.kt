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

package com.eltavine.duckdetector.features.zygisk.domain

enum class ZygiskInitTracerState(val label: String) {
    NOT_COLLECTED("Not collected"),
    EVALUATED("Evaluated"),
    UNSUPPORTED("Unsupported"),
    UNAVAILABLE("Unavailable"),
    PERMISSION_DENIED("Permission limited"),
    INCONCLUSIVE("Inconclusive"),
}

data class ZygiskInitTracerObservation(
    val state: ZygiskInitTracerState = ZygiskInitTracerState.NOT_COLLECTED,
    val initTracedThreads: Int = 0,
    val initDerivedThreads: Int = 0,
    val untracedBaselineSyscr: Int = 0,
    val tracedControlDelta: Int = 0,
    val perThreadSyscr: Int = 0,
    val initExcessSyscr: Int = 0,
    val roundsConfirmed: Int = 0,
    val detail: String = "PID 1 ptrace side-channel was not evaluated.",
) {
    val hasEvidence: Boolean
        get() = state == ZygiskInitTracerState.EVALUATED && initTracedThreads > 0
}
