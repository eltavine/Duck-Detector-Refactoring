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

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerObservation
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerState
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.localized
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

internal fun packageManagerSignal(
    observation: LSPosedPackageManagerObservation,
): List<LSPosedSignal> {
    if (!observation.anomalous) return emptyList()
    val evidence = observation.diagnostics()
    val signal = LSPosedSignal(
        id = "package_manager_validation_bypass",
        probe = LSPosedProbe.PACKAGE_MANAGER,
        label = "Package Manager validation bypass",
        value = "Pending user action (-1)",
        group = LSPosedSignalGroup.RUNTIME,
        severity = LSPosedSignalSeverity.WARNING,
        detail = "An intentionally invalid package reached PackageInstaller's user-action path instead of failing validation. " +
            "This is a generic system_server package manager validation anomaly; it does not identify LSPosed or a specific hook. $evidence",
    ).localized(
        labelKey = LSPosedCopyKey.SL_PACKAGE_MANAGER,
        value = lsposedText(LSPosedCopyKey.MS_PM_PENDING),
        detail = lsposedText(LSPosedCopyKey.SD_PACKAGE_MANAGER, lsposedLiteral(evidence)),
    )
    return listOf(signal)
}

internal fun packageManagerMethod(observation: LSPosedPackageManagerObservation): LSPosedMethodResult {
    val (summary, summaryCopy) = when (observation.state) {
        LSPosedPackageManagerState.CLEAN_REJECTED ->
            "Expected rejection (4)" to lsposedText(LSPosedCopyKey.MS_PM_REJECTED)
        LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION ->
            "Pending user action (-1)" to lsposedText(LSPosedCopyKey.MS_PM_PENDING)
        LSPosedPackageManagerState.OTHER_STATUS -> observation.status?.let { status ->
            "Status $status" to lsposedText(LSPosedCopyKey.MS_PM_STATUS, lsposedLiteral(status.toString()))
        } ?: ("Inconclusive" to lsposedText(LSPosedCopyKey.MS_PM_INCONCLUSIVE))
        LSPosedPackageManagerState.TIMED_OUT -> "Timed out" to lsposedText(LSPosedCopyKey.MS_PM_TIMED_OUT)
        LSPosedPackageManagerState.UNAVAILABLE -> "Unavailable" to lsposedText(LSPosedCopyKey.VALUE_UNAVAILABLE)
        LSPosedPackageManagerState.UNSUPPORTED -> "Unsupported" to lsposedText(LSPosedCopyKey.SM_UNSUPPORTED)
    }
    val evidence = observation.diagnostics()
    return LSPosedMethod.PACKAGE_MANAGER_PROBE.result(
        summary = summary,
        summaryCopy = summaryCopy,
        outcome = when {
            observation.anomalous -> LSPosedMethodOutcome.WARNING
            observation.state == LSPosedPackageManagerState.CLEAN_REJECTED -> LSPosedMethodOutcome.CLEAN
            else -> LSPosedMethodOutcome.SUPPORT
        },
        detail = "Commits an unsigned manifest-only archive through PackageInstaller; stock rejects it with STATUS_FAILURE_INVALID(4). " +
            "A pending user action (-1) is a generic system_server package manager validation anomaly, not LSPosed identification. $evidence",
        detailCopy = lsposedText(LSPosedCopyKey.MD_PACKAGE_MANAGER, lsposedLiteral(evidence)),
    )
}

private fun LSPosedPackageManagerObservation.diagnostics(): String = buildString {
    append("state=").append(state.name)
    stage?.let { append(" stage=").append(it.name) }
    status?.let { append(" status=").append(it) }
    legacyStatus?.let { append(" legacy_status=").append(it) }
    if (callbackReceived) append(" callback=received")
    if (timedOut) append(" callback=timeout")
    statusMessage?.takeIf { it.isNotBlank() }?.let { append(" message=").append(it) }
    exceptionMessage?.takeIf { it.isNotBlank() }?.let { append(" exception=").append(it) }
    detail?.takeIf { it.isNotBlank() }?.let { append(" detail=").append(it) }
}
