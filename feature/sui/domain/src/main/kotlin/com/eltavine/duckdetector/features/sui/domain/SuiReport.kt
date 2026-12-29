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

package com.eltavine.duckdetector.features.sui.domain

enum class SuiStage {
    LOADING,
    READY,
    FAILED,
}

enum class SuiSignalState {
    DETECTED, TIMING_ANOMALY, ARTIFACT, CONTEXT, NOT_OBSERVED, UNAVAILABLE, UNSUPPORTED, DIAGNOSTIC_UNAVAILABLE, EXPERIMENTAL_TIMING_ANOMALY,
}

/** Evidence families, independent of presentation text or process scope. */
enum class SuiSignalGroup {
    BINDER,
    TIMING,
    MOUNTS,
    FILES,
    PROCESS,
    PACKAGES,
    ENVIRONMENT,
    DIAGNOSTICS,
    COVERAGE,
}

/** One piece of evidence a Sui probe observed. */
data class SuiSignal(
    val label: String,
    val detail: String,
    val state: SuiSignalState = SuiSignalState.DETECTED,
    val group: SuiSignalGroup = SuiSignalGroup.COVERAGE,
    /** Structured origin of [label]; null for legacy callers that only supply canonical text. */
    val labelSemantics: SuiSignalLabel? = null,
    /** Structured origin of [detail]; null for legacy callers that only supply canonical text. */
    val detailSemantics: SuiSignalDetail? = null,
)

/** What one Sui scan observed, before any judgement. */
data class SuiReport(
    val stage: SuiStage,
    val signals: List<SuiSignal>,
    /** False when no probe could observe the device, so an empty [signals] says nothing about it. */
    val probed: Boolean,
    /** Why no probe could observe the device, when [probed] is false. */
    val unavailableReason: String? = null,
    val errorMessage: String? = null,
) {
    companion object {
        fun loading(): SuiReport = SuiReport(
            stage = SuiStage.LOADING,
            signals = emptyList(),
            probed = false,
        )

        fun failed(message: String): SuiReport = SuiReport(
            stage = SuiStage.FAILED,
            signals = emptyList(),
            probed = false,
            errorMessage = message,
        )
    }
}
