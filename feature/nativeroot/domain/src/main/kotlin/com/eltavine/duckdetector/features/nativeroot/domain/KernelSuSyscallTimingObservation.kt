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

package com.eltavine.duckdetector.features.nativeroot.domain

enum class KernelSuSyscallTimingState {
    NOT_REQUESTED,
    UNSUPPORTED,
    MEASURED,
    UNAVAILABLE,
    INCONCLUSIVE,
}

/** Standalone decompiled-style faccessat/fchownat comparator; not a root-family identity. */
data class KernelSuSyscallTimingObservation(
    val state: KernelSuSyscallTimingState = KernelSuSyscallTimingState.NOT_REQUESTED,
    val anomalies: Int = 0,
    val cpu: Int = -1,
    val affinityBound: Boolean = false,
    val affinityRestored: Boolean = true,
    val frequencyHz: ULong = 0u,
    val faccessatFailures: Int = 0,
    val fchownatFailures: Int = 0,
    val controlAnomalies: Int = 0,
    val attempts: Int = 0,
    val frequencyStepped: Boolean = false,
    val detail: String = "",
) {
    companion object {
        const val SAMPLE_COUNT = 10_000
        const val THRESHOLD = 7_000
        const val MAX_CONTROL_ANOMALIES = 1_000
        const val MAX_ATTEMPTS = 3
    }

    // Strict > 7000 on two independently sorted 10,000-element arrays.
    val detected: Boolean get() = state == KernelSuSyscallTimingState.MEASURED &&
        anomalies > THRESHOLD
}
