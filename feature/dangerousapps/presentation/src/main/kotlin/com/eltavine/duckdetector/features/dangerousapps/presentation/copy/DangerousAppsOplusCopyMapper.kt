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

package com.eltavine.duckdetector.features.dangerousapps.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusDebugPackages
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusQueryScope
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusSettingState
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsDetailRowCopy

internal fun oplusDebugPackagesRowsCopy(report: OplusDebugPackages): List<DangerousAppsDetailRowCopy> {
    val matched = report.matchedPackages.isNotEmpty()
    val support = DetectorStatus.info(InfoKind.SUPPORT)
    val recordsRow = DangerousAppsDetailRowCopy(
        label = message(DangerousAppsCopyKey.METHOD_OPLUS_DEBUG_PACKAGE),
        value = message(
            when (report.state) {
                OplusSettingState.NOT_COLLECTED -> DangerousAppsCopyKey.OPLUS_NOT_COLLECTED
                OplusSettingState.UNSUPPORTED -> DangerousAppsCopyKey.HMA_STATE_UNSUPPORTED
                OplusSettingState.EMPTY -> DangerousAppsCopyKey.OPLUS_NOT_EVALUATED
                OplusSettingState.PERMISSION_DENIED -> DangerousAppsCopyKey.OPLUS_ACCESS_DENIED
                OplusSettingState.UNAVAILABLE -> DangerousAppsCopyKey.VALUE_UNAVAILABLE
                OplusSettingState.INVALID, OplusSettingState.UNSTABLE ->
                    DangerousAppsCopyKey.HMA_STATE_INCONCLUSIVE
                OplusSettingState.TOO_LARGE -> DangerousAppsCopyKey.OPLUS_SIZE_LIMIT_EXCEEDED
                OplusSettingState.AVAILABLE ->
                    if (matched) DangerousAppsCopyKey.OPLUS_MATCH else DangerousAppsCopyKey.OPLUS_OBSERVED
            },
        ),
        status = if (matched) DetectorStatus.warning() else support,
        detail = recordsDetailCopy(report, matched),
    )
    if (report.state != OplusSettingState.AVAILABLE) return listOf(recordsRow)
    val mismatch = report.visibilityMismatch
    val visibilityRow = DangerousAppsDetailRowCopy(
        label = message(DangerousAppsCopyKey.METHOD_OPLUS_PACKAGE_MANAGER),
        value = message(
            when {
                mismatch -> DangerousAppsCopyKey.IMPACT_VALUE_PACKAGE_VISIBILITY_MISMATCH
                report.missingCount > 0 -> DangerousAppsCopyKey.HMA_STATE_INCONCLUSIVE
                report.limits.isNotEmpty() -> DangerousAppsCopyKey.HMA_STATE_PARTIAL
                report.comparedCount == 0 -> DangerousAppsCopyKey.OPLUS_NOT_EVALUATED
                else -> DangerousAppsCopyKey.HMA_STATE_CONSISTENT
            },
        ),
        status = if (mismatch) DetectorStatus.warning() else support,
        detail = visibilityDetailCopy(report),
    )
    return listOf(recordsRow, visibilityRow)
}

private fun recordsDetailCopy(report: OplusDebugPackages, matched: Boolean): UiText? = when {
    report.state == OplusSettingState.UNSTABLE -> limitsCopy(report)
    report.state != OplusSettingState.AVAILABLE -> null
    matched -> message(
        DangerousAppsCopyKey.LIST_JOIN_LINES,
        nested(message(DangerousAppsCopyKey.OPLUS_RECORD_DETAIL)),
        nested(joinCopy(report.matchedPackages.map(::raw))),
    )
    else -> message(DangerousAppsCopyKey.OPLUS_RECORD_DETAIL)
}

private fun visibilityDetailCopy(report: OplusDebugPackages): UiText {
    val scopeMethod = if (report.scope == OplusQueryScope.FULL) {
        "getInstalledPackages + getPackageInfo"
    } else {
        "<queries> + getPackageInfo"
    }
    val lines = buildList {
        add(
            message(
                DangerousAppsCopyKey.OPLUS_COMPARISON_COUNTS,
                rawArg(scopeMethod),
                count(report.comparedCount),
                count(report.missingCount),
            ),
        )
        if (report.missingTargets.isNotEmpty()) add(joinCopy(report.missingTargets.map(::raw)))
        if (report.missingCount > 0) add(message(DangerousAppsCopyKey.OPLUS_DIFFERENCE_DETAIL))
        if (report.limits.isNotEmpty()) add(limitsCopy(report))
    }
    return lines.reduce { accumulated, line ->
        message(DangerousAppsCopyKey.LIST_JOIN_LINES, nested(accumulated), nested(line))
    }
}

private fun limitsCopy(report: OplusDebugPackages): UiText =
    if (report.limits.isEmpty()) {
        raw("")
    } else {
        joinCopy(report.limits.map { raw(it.name) })
    }
