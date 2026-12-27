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
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppFinding
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppTarget
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsStage
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethod
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistory
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHmaAlertCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsPackageHistoryCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsPackageItemCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsTargetAppCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsTargetGroupCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsTargetsDialogCopy

internal fun dangerousAppsPackageItemsCopy(report: DangerousAppsReport): List<DangerousAppsPackageItemCopy> =
    when (report.stage) {
        DangerousAppsStage.LOADING, DangerousAppsStage.FAILED -> emptyList()
        DangerousAppsStage.READY -> report.findings
            .sortedWith(
                compareByDescending<DangerousAppFinding> { it.methods.size }
                    .thenBy { it.target.appName.lowercase() },
            )
            .map(::findingCopy)
    }

internal fun dangerousAppsHmaAlertCopy(report: DangerousAppsReport): DangerousAppsHmaAlertCopy? {
    if (report.hiddenFromPackageManager.isEmpty()) return null
    return DangerousAppsHmaAlertCopy(
        title = message(DangerousAppsCopyKey.HMA_ALERT_TITLE),
        summary = message(DangerousAppsCopyKey.HMA_ALERT_SUMMARY),
        hiddenPackages = report.hiddenFromPackageManager.map(::findingCopy),
    )
}

internal fun dangerousAppsHistoryCopy(report: DangerousAppsReport): DangerousAppsPackageHistoryCopy? {
    if (report.stage != DangerousAppsStage.READY) return null
    val history = report.packageChangeHistory
    return DangerousAppsPackageHistoryCopy(
        summary = historySummaryCopy(history),
        packages = if (history.state == PackageChangeHistoryState.AVAILABLE) {
            history.matchedTargets.map(::dangerousAppsTargetAppCopy)
        } else {
            emptyList()
        },
    )
}

private fun historySummaryCopy(history: PackageChangeHistory): UiText = when (history.state) {
    PackageChangeHistoryState.NOT_COLLECTED -> message(DangerousAppsCopyKey.HISTORY_NOT_COLLECTED)
    PackageChangeHistoryState.PERMISSION_DENIED -> message(DangerousAppsCopyKey.HISTORY_PERMISSION_DENIED)
    PackageChangeHistoryState.UNAVAILABLE -> message(DangerousAppsCopyKey.HISTORY_UNAVAILABLE)
    PackageChangeHistoryState.INVALID_RESPONSE -> message(DangerousAppsCopyKey.HISTORY_INVALID_RESPONSE)
    PackageChangeHistoryState.AVAILABLE -> history.sequenceNumber?.let { sequence ->
        plural(
            DangerousAppsCopyKey.HISTORY_AVAILABLE_SEQUENCE,
            history.matchedTargets.size,
            count(history.matchedTargets.size),
            rawArg(sequence.toString()),
        )
    } ?: plural(
        DangerousAppsCopyKey.HISTORY_AVAILABLE_NO_SEQUENCE,
        history.matchedTargets.size,
        count(history.matchedTargets.size),
    )
}

internal fun dangerousAppsTargetsDialogCopy(report: DangerousAppsReport): DangerousAppsTargetsDialogCopy {
    val grouped = report.targets.groupBy { target -> target.category }
    return DangerousAppsTargetsDialogCopy(
        title = message(DangerousAppsCopyKey.DIALOG_TITLE),
        summary = message(DangerousAppsCopyKey.DIALOG_SUMMARY),
        closeLabel = message(DangerousAppsCopyKey.DIALOG_CLOSE),
        overviewLabel = message(DangerousAppsCopyKey.DIALOG_OVERVIEW),
        targetsMetricLabel = message(DangerousAppsCopyKey.FACT_TARGETS),
        categoriesMetricLabel = message(DangerousAppsCopyKey.FACT_CATEGORIES),
        targetsMetricValue = message(DangerousAppsCopyKey.VALUE_COUNT, count(report.targets.size)),
        categoriesMetricValue = message(DangerousAppsCopyKey.VALUE_COUNT, count(grouped.size)),
        groups = grouped.map { (category, targets) ->
            DangerousAppsTargetGroupCopy(
                category = category,
                label = message(category.copyKey()),
                targets = targets.map(::dangerousAppsTargetAppCopy),
            )
        },
    )
}

internal fun dangerousAppsTargetAppCopy(target: DangerousAppTarget): DangerousAppsTargetAppCopy =
    DangerousAppsTargetAppCopy(
        appName = raw(target.appName),
        packageName = raw(target.packageName),
        category = target.category,
        categoryLabel = message(target.category.copyKey()),
    )

private fun findingCopy(finding: DangerousAppFinding): DangerousAppsPackageItemCopy =
    DangerousAppsPackageItemCopy(
        appName = raw(finding.target.appName),
        packageName = raw(finding.target.packageName),
        methods = finding.methods.map(::methodDisplayCopy),
    )

private fun methodDisplayCopy(method: DangerousDetectionMethod): UiText =
    method.detail?.let(::raw) ?: message(method.kind.copyKey())
