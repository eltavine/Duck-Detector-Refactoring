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
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerState

/**
 * Only STATUS_PENDING_USER_ACTION(-1) is a validation-bypass anomaly. SecurityException and
 * setup failures are reported unavailable with their failed stage.
 */
internal object PackageManagerProbePolicy {
    const val STATUS_PENDING_USER_ACTION = -1
    const val STATUS_FAILURE_INVALID = 4

    fun fromCallback(
        status: Int?,
        legacyStatus: Int?,
        statusMessage: String?,
    ): LSPosedPackageManagerObservation {
        val state = when (status) {
            STATUS_PENDING_USER_ACTION -> LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION
            STATUS_FAILURE_INVALID -> LSPosedPackageManagerState.CLEAN_REJECTED
            else -> LSPosedPackageManagerState.OTHER_STATUS
        }
        return LSPosedPackageManagerObservation(
            state = state,
            status = status,
            legacyStatus = legacyStatus,
            statusMessage = statusMessage,
            callbackReceived = true,
        )
    }

    fun fromSecurityException(
        stage: LSPosedPackageManagerStage?,
        message: String?,
    ): LSPosedPackageManagerObservation =
        LSPosedPackageManagerObservation(
            state = LSPosedPackageManagerState.UNAVAILABLE,
            stage = stage,
            exceptionMessage = message,
        )

    fun timedOut(stage: LSPosedPackageManagerStage? = null): LSPosedPackageManagerObservation =
        LSPosedPackageManagerObservation(
            state = LSPosedPackageManagerState.TIMED_OUT,
            timedOut = true,
            stage = stage,
        )

    fun unavailable(
        reason: String?,
        stage: LSPosedPackageManagerStage? = null,
    ): LSPosedPackageManagerObservation =
        LSPosedPackageManagerObservation(
            state = LSPosedPackageManagerState.UNAVAILABLE,
            detail = reason,
            stage = stage,
        )

    fun unsupported(reason: String?): LSPosedPackageManagerObservation =
        LSPosedPackageManagerObservation(
            state = LSPosedPackageManagerState.UNSUPPORTED,
            detail = reason,
        )
}
