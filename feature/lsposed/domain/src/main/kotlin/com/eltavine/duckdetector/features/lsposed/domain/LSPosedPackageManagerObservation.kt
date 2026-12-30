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

package com.eltavine.duckdetector.features.lsposed.domain

enum class LSPosedPackageManagerState {
    CLEAN_REJECTED,
    ANOMALOUS_PENDING_USER_ACTION,
    OTHER_STATUS,
    TIMED_OUT,
    UNAVAILABLE,
    UNSUPPORTED,
}

enum class LSPosedPackageManagerStage {
    LOCK,
    ARCHIVE,
    CREATE_SESSION,
    CALLBACK_SETUP,
    OPEN_SESSION,
    WRITE,
    COMMIT,
    AWAIT_CALLBACK,
}

/** Observation from a deliberately invalid PackageInstaller session commit. */
data class LSPosedPackageManagerObservation(
    val state: LSPosedPackageManagerState = LSPosedPackageManagerState.UNAVAILABLE,
    val status: Int? = null,
    val legacyStatus: Int? = null,
    val statusMessage: String? = null,
    val callbackReceived: Boolean = false,
    val timedOut: Boolean = false,
    val exceptionMessage: String? = null,
    val detail: String? = null,
    val stage: LSPosedPackageManagerStage? = null,
) {
    /** Only a pending user-action callback is a validation-bypass anomaly. */
    val anomalous: Boolean
        get() = state == LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION

    val hasCompleteCoverage: Boolean
        get() = state == LSPosedPackageManagerState.CLEAN_REJECTED ||
            state == LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION
}
