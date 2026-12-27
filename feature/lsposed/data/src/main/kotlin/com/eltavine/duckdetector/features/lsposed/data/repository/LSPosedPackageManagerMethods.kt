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

package com.eltavine.duckdetector.features.lsposed.data.repository

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerObservation
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerState
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity

internal fun packageManagerSignal(
    observation: LSPosedPackageManagerObservation,
): List<LSPosedSignal> {
    if (!observation.anomalous) return emptyList()
    val value = when (observation.state) {
        LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION -> "Pending user action (-1)"
        else -> observation.state.name
    }
    val detail = buildString {
        append("An intentionally invalid package reached PackageInstaller's user-action path instead of failing validation. ")
        append("This is a generic system_server package manager validation anomaly; it does not identify LSPosed or a specific hook.")
        append(" state=").append(observation.state.name)
        observation.stage?.let { append(" stage=").append(it.name) }
        observation.status?.let { append(" status=").append(it) }
        observation.legacyStatus?.let { append(" legacy_status=").append(it) }
        if (observation.callbackReceived) append(" callback=received")
        if (observation.timedOut) append(" callback=timeout")
        observation.statusMessage?.takeIf { it.isNotBlank() }?.let { append(" message=").append(it) }
        observation.exceptionMessage?.takeIf { it.isNotBlank() }?.let { append(" exception=").append(it) }
        observation.detail?.takeIf { it.isNotBlank() }?.let { append(" detail=").append(it) }
    }
    return listOf(
        LSPosedSignal(
            id = "package_manager_validation_bypass",
            probe = LSPosedProbe.PACKAGE_MANAGER,
            label = "Package Manager validation bypass",
            value = value,
            group = LSPosedSignalGroup.RUNTIME,
            severity = LSPosedSignalSeverity.WARNING,
            detail = detail,
        ),
    )
}

internal fun packageManagerSummary(observation: LSPosedPackageManagerObservation): String =
    when (observation.state) {
        LSPosedPackageManagerState.CLEAN_REJECTED -> "Expected rejection (4)"
        LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION -> "Pending user action (-1)"
        LSPosedPackageManagerState.OTHER_STATUS ->
            observation.status?.let { "Status $it" } ?: "Inconclusive"

        LSPosedPackageManagerState.TIMED_OUT -> "Timed out"
        LSPosedPackageManagerState.UNAVAILABLE -> "Unavailable"
        LSPosedPackageManagerState.UNSUPPORTED -> "Unsupported"
    }

internal fun packageManagerDetail(observation: LSPosedPackageManagerObservation): String =
    buildString {
        append("Commits an unsigned manifest-only archive through PackageInstaller; stock rejects it with STATUS_FAILURE_INVALID(4). ")
        append("A pending user action (-1) is a generic system_server package manager validation anomaly, not LSPosed identification. ")
        append("state=").append(observation.state.name)
        observation.stage?.let { append(" stage=").append(it.name) }
        observation.status?.let { append(" status=").append(it) }
        observation.legacyStatus?.let { append(" legacy_status=").append(it) }
        if (observation.callbackReceived) append(" callback=received")
        if (observation.timedOut) append(" callback=timeout")
        observation.statusMessage?.takeIf { it.isNotBlank() }?.let { append(" message=").append(it) }
        observation.exceptionMessage?.takeIf { it.isNotBlank() }?.let { append(" exception=").append(it) }
        observation.detail?.takeIf { it.isNotBlank() }?.let { append(" detail=").append(it) }
    }
