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
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsStage
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeState
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState

internal fun dangerousAppsVerdictCopy(report: DangerousAppsReport): UiText = when (report.stage) {
    DangerousAppsStage.LOADING -> message(DangerousAppsCopyKey.VERDICT_SCANNING)
    DangerousAppsStage.FAILED -> message(DangerousAppsCopyKey.VERDICT_INVENTORY_FAILED)
    DangerousAppsStage.READY -> when {
        report.hiddenCount > 0 -> message(DangerousAppsCopyKey.VERDICT_CONCEALMENT)
        report.behaviorChecks.any { it.state == HmaCheckState.INCONSISTENT } ->
            message(DangerousAppsCopyKey.VERDICT_BEHAVIOR_MISMATCH)
        report.behaviorChecks.any { it.state == HmaCheckState.TIMING_ANOMALY } ->
            message(DangerousAppsCopyKey.VERDICT_TIMING_ANOMALY)
        report.behaviorChecks.any { it.state == HmaCheckState.EXPERIMENTAL_ANOMALY } ->
            message(DangerousAppsCopyKey.VERDICT_UID_DISCREPANCY)
        report.detectedCount > 0 -> plural(
            DangerousAppsCopyKey.VERDICT_RISKY_PACKAGES,
            report.detectedCount,
            count(report.detectedCount),
        )
        report.thanoxIpc.state == ThanoxIpcState.MATCHED -> message(DangerousAppsCopyKey.VERDICT_THANOX)
        report.suspiciousSharedStorageDenied -> message(DangerousAppsCopyKey.VERDICT_SHARED_STORAGE_DENIED)
        report.suspiciousLowPmInventory -> message(DangerousAppsCopyKey.VERDICT_LOW_PM)
        report.oplusDebugPackages.visibilityMismatch ->
            message(DangerousAppsCopyKey.IMPACT_VALUE_PACKAGE_VISIBILITY_MISMATCH)
        report.oplusDebugPackages.needsReview -> message(DangerousAppsCopyKey.OPLUS_MATCH)
        report.packageVisibility == DangerousPackageVisibility.RESTRICTED ->
            message(DangerousAppsCopyKey.VERDICT_VISIBILITY_LIMITED)
        report.packageVisibility == DangerousPackageVisibility.UNKNOWN ->
            message(DangerousAppsCopyKey.VERDICT_INVENTORY_UNAVAILABLE)
        report.behaviorChecks.any { it.state != HmaCheckState.CONSISTENT } ->
            message(DangerousAppsCopyKey.VERDICT_BEHAVIOR_INCOMPLETE)
        !report.thanoxIpc.complete -> message(DangerousAppsCopyKey.VERDICT_THANOX_INCOMPLETE)
        report.packageInstallerProbe.incomplete -> message(DangerousAppsCopyKey.VERDICT_INSTALLER_INCOMPLETE)
        report.packageChangeHistory.state != PackageChangeHistoryState.AVAILABLE ->
            message(DangerousAppsCopyKey.VERDICT_HISTORY_INCOMPLETE)
        report.packageChangeHistory.matchedTargets.isNotEmpty() ->
            message(DangerousAppsCopyKey.VERDICT_HISTORY_OBSERVED)
        report.oplusDebugPackages.incomplete -> message(DangerousAppsCopyKey.OPLUS_INCOMPLETE_VERDICT)
        else -> message(DangerousAppsCopyKey.VERDICT_NO_RISKY)
    }
}

internal fun dangerousAppsSummaryCopy(report: DangerousAppsReport): UiText = when (report.stage) {
    DangerousAppsStage.LOADING -> message(DangerousAppsCopyKey.SUMMARY_LOADING)
    DangerousAppsStage.FAILED -> dangerousAppsIssueSummaryCopy(report)
        ?: message(DangerousAppsCopyKey.SUMMARY_FAILED_FALLBACK)
    DangerousAppsStage.READY -> when {
        report.hiddenCount > 0 -> plural(
            DangerousAppsCopyKey.SUMMARY_HIDDEN,
            report.hiddenCount,
            count(report.hiddenCount),
        )
        report.behaviorChecks.any {
            it.kind == HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY && it.state == HmaCheckState.INCONSISTENT
        } -> message(DangerousAppsCopyKey.SUMMARY_INPUT_METHOD_MISMATCH)
        report.behaviorChecks.any { it.state == HmaCheckState.INCONSISTENT } ->
            message(DangerousAppsCopyKey.SUMMARY_BEHAVIOR_INCONSISTENT)
        report.behaviorChecks.any { it.state == HmaCheckState.TIMING_ANOMALY } ->
            message(DangerousAppsCopyKey.SUMMARY_TIMING_ANOMALY)
        report.behaviorChecks.any { it.state == HmaCheckState.EXPERIMENTAL_ANOMALY } ->
            message(DangerousAppsCopyKey.SUMMARY_UID_DISCREPANCY)
        report.detectedCount > 0 -> catalogMatchSummary(report)
        report.thanoxIpc.state == ThanoxIpcState.MATCHED -> message(DangerousAppsCopyKey.SUMMARY_THANOX_MATCHED)
        report.suspiciousSharedStorageDenied -> message(DangerousAppsCopyKey.SUMMARY_SHARED_STORAGE_DENIED)
        report.suspiciousLowPmInventory -> plural(
            DangerousAppsCopyKey.SUMMARY_LOW_PM_INVENTORY,
            report.packageManagerVisibleCount,
            count(report.packageManagerVisibleCount),
        )
        report.oplusDebugPackages.visibilityMismatch -> message(DangerousAppsCopyKey.OPLUS_DIFFERENCE_DETAIL)
        report.oplusDebugPackages.needsReview -> message(DangerousAppsCopyKey.OPLUS_RECORD_DETAIL)
        report.packageVisibility == DangerousPackageVisibility.RESTRICTED ->
            message(DangerousAppsCopyKey.SUMMARY_VISIBILITY_RESTRICTED)
        report.packageVisibility == DangerousPackageVisibility.UNKNOWN -> dangerousAppsIssueSummaryCopy(report)
            ?: message(DangerousAppsCopyKey.SUMMARY_VISIBILITY_UNKNOWN_FALLBACK)
        report.behaviorChecks.any { it.state != HmaCheckState.CONSISTENT } ->
            message(DangerousAppsCopyKey.SUMMARY_BEHAVIOR_INCOMPLETE)
        !report.thanoxIpc.complete -> message(DangerousAppsCopyKey.SUMMARY_THANOX_INCOMPLETE)
        report.packageInstallerProbe.state == PackageInstallerProbeState.CONTROL_MISMATCH ->
            message(DangerousAppsCopyKey.SUMMARY_INSTALLER_CONTROL_MISMATCH)
        report.packageInstallerProbe.state == PackageInstallerProbeState.PARTIAL -> message(
            DangerousAppsCopyKey.SUMMARY_INSTALLER_PARTIAL,
            count(report.packageInstallerProbe.evaluatedTargets),
            count(report.packageInstallerProbe.totalTargets),
        )
        report.packageInstallerProbe.state == PackageInstallerProbeState.UNAVAILABLE ->
            message(DangerousAppsCopyKey.SUMMARY_INSTALLER_UNAVAILABLE)
        report.packageChangeHistory.state != PackageChangeHistoryState.AVAILABLE ->
            message(DangerousAppsCopyKey.SUMMARY_HISTORY_INCOMPLETE)
        report.packageChangeHistory.matchedTargets.isNotEmpty() -> plural(
            DangerousAppsCopyKey.SUMMARY_HISTORY_MATCHED,
            report.packageChangeHistory.matchedTargets.size,
            count(report.packageChangeHistory.matchedTargets.size),
        )
        report.oplusDebugPackages.incomplete -> message(DangerousAppsCopyKey.OPLUS_INCOMPLETE_DETAIL)
        else -> message(DangerousAppsCopyKey.SUMMARY_NO_HITS)
    }
}

private fun catalogMatchSummary(report: DangerousAppsReport): UiText {
    val detected = report.detectedCount
    val categories = report.findings.map { it.target.category }.distinct().size
    val categoryCount = plural(
        DangerousAppsCopyKey.SUMMARY_CATEGORY_COUNT,
        categories,
        count(categories),
    )
    return if (report.suspiciousLowPmInventory) {
        plural(
            DangerousAppsCopyKey.SUMMARY_CATALOG_MATCH_LOW_PM,
            detected,
            count(detected),
            nested(categoryCount),
            count(report.packageManagerVisibleCount),
        )
    } else {
        plural(
            DangerousAppsCopyKey.SUMMARY_CATALOG_MATCH,
            detected,
            count(detected),
            nested(categoryCount),
        )
    }
}
