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

package com.eltavine.duckdetector.features.dangerousapps.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsStage
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeState
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import com.eltavine.duckdetector.features.dangerousapps.domain.toDetectorStatus
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsDetailRowModel
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFact
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFactModel

internal fun dangerousAppsImpactRows(report: DangerousAppsReport): List<DangerousAppsDetailRowModel> = listOf(
    DangerousAppsDetailRowModel("Interpretation", when {
        report.stage != DangerousAppsStage.READY -> "Evaluation incomplete"
        report.hiddenCount > 0 -> "Package visibility mismatch"
        report.behaviorChecks.any { it.state in setOf(HmaCheckState.INCONSISTENT, HmaCheckState.TIMING_ANOMALY) } -> "Behavior evidence observed"
        report.behaviorChecks.any { it.state == HmaCheckState.EXPERIMENTAL_ANOMALY } -> "Experimental UID discrepancy observed"
        report.detectedCount > 0 -> "Catalog package presence"
        report.thanoxIpc.state == ThanoxIpcState.MATCHED -> "Runtime service presence"
        report.oplusDebugPackages.visibilityMismatch -> OPLUS_MISMATCH
        report.oplusDebugPackages.needsReview -> OPLUS_MATCH
        else -> "Available evidence only"
    }, report.toDetectorStatus(),
        "Package matches, runtime interfaces and platform behavior checks have separate scopes. Behavior mismatches do not identify a hiding module; timing anomalies have lower confidence. Package history does not establish current installation, and none of these observations proves root access."),
)

internal fun dangerousAppsMethodRows(report: DangerousAppsReport): List<DangerousAppsDetailRowModel> {
    if (report.stage != DangerousAppsStage.READY) {
        return listOf(DangerousAppsDetailRowModel("Package and behavior probes",
            if (report.stage == DangerousAppsStage.LOADING) "Pending" else "Unavailable", report.toDetectorStatus()))
    }
    return report.packageHitMethods()
        .map { method ->
            val hits = report.findings.count { finding -> finding.methods.any { it.kind == method } }
            val hidden = report.hiddenFromPackageManager.any { finding -> finding.methods.any { it.kind == method && it.hmaEligible } }
            DangerousAppsDetailRowModel(method.label, "$hits package hit(s)", when {
                hidden -> DetectorStatus.danger()
                hits > 0 -> DetectorStatus.warning()
                else -> DetectorStatus.info(InfoKind.SUPPORT)
            }, "A listed probe ran in this scan. Zero hits do not establish full visibility; related package probes can share the same underlying mechanism.")
        } + report.thanoxIpc.toMethodRow() + listOfNotNull(packageInstallerMethodRow(report)) +
        report.oplusDebugPackages.methodRows() + report.behaviorChecks.map { check ->
        DangerousAppsDetailRowModel(check.kind.label, check.state.label, when (check.state) {
            HmaCheckState.INCONSISTENT, HmaCheckState.TIMING_ANOMALY,
            HmaCheckState.EXPERIMENTAL_ANOMALY -> DetectorStatus.warning()
            HmaCheckState.CONSISTENT -> DetectorStatus.allClear()
            HmaCheckState.UNAVAILABLE -> DetectorStatus.info(InfoKind.ERROR)
            HmaCheckState.UNSUPPORTED, HmaCheckState.INCONCLUSIVE,
            HmaCheckState.PERMISSION_LIMITED, HmaCheckState.PARTIAL -> DetectorStatus.info(InfoKind.SUPPORT)
        }, buildString {
            append(check.detail)
            if (check.packages.isNotEmpty()) append(" Packages: ${check.packages.joinToString()}.")
            if (check.uids.isNotEmpty()) append(" UIDs: ${check.uids.joinToString()}.")
        })
    }
}

// The export and the localized card both give IPC and session coverage their own rows.
internal fun DangerousAppsReport.packageHitMethods() = probesRan.filter {
    it != DangerousDetectionMethodKind.THANOX_IPC && it != DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION
}

internal fun DangerousAppsReport.packageInstallerMethodStatus(): DetectorStatus {
    val method = DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION
    val hidden = hiddenFromPackageManager.any { finding ->
        finding.methods.any { it.kind == method && it.hmaEligible }
    }
    return when {
        hidden -> DetectorStatus.danger()
        findings.any { finding -> finding.methods.any { it.kind == method } } -> DetectorStatus.warning()
        packageInstallerProbe.state == PackageInstallerProbeState.UNAVAILABLE -> DetectorStatus.info(InfoKind.ERROR)
        else -> DetectorStatus.info(InfoKind.SUPPORT)
    }
}

private fun packageInstallerMethodRow(report: DangerousAppsReport): DangerousAppsDetailRowModel? {
    val probe = report.packageInstallerProbe
    val method = DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION
    val value = when (probe.state) {
        PackageInstallerProbeState.AVAILABLE ->
            "Controls consistent · ${probe.evaluatedTargets}/${probe.totalTargets} checked"
        PackageInstallerProbeState.PARTIAL ->
            "Partially evaluated · ${probe.evaluatedTargets}/${probe.totalTargets} checked"
        PackageInstallerProbeState.CONTROL_MISMATCH -> "Controls inconsistent"
        PackageInstallerProbeState.UNAVAILABLE -> "Unavailable"
        PackageInstallerProbeState.UNSUPPORTED -> "Unsupported"
        PackageInstallerProbeState.NOT_COLLECTED -> return null
    }
    val detail = when (probe.state) {
        PackageInstallerProbeState.AVAILABLE ->
            "Two random absent controls agreed and the caller package control differed from the baseline. ${probe.evaluatedTargets} target(s) evaluated; raw session identifiers are not retained."
        PackageInstallerProbeState.PARTIAL ->
            "Two random absent controls agreed and the caller package control differed. ${probe.evaluatedTargets}/${probe.totalTargets} target(s) evaluated; ${probe.failedTargets} failed and were not treated as absent."
        PackageInstallerProbeState.CONTROL_MISMATCH ->
            "The two random absent controls or the caller package control did not produce the expected signatures; blacklist targets were not evaluated."
        PackageInstallerProbeState.UNAVAILABLE ->
            "The PackageInstaller session probe could not run; target absence is inconclusive."
        PackageInstallerProbeState.UNSUPPORTED ->
            "Requires Android 14 (API 34) or newer; no target was evaluated."
        PackageInstallerProbeState.NOT_COLLECTED -> ""
    }
    return DangerousAppsDetailRowModel(method.label, value, report.packageInstallerMethodStatus(), detail)
}

internal fun dangerousAppsRuntimeFact(report: DangerousAppsReport): DangerousAppsHeaderFactModel {
    val hits = report.behaviorChecks.count {
        it.state in setOf(HmaCheckState.INCONSISTENT, HmaCheckState.TIMING_ANOMALY, HmaCheckState.EXPERIMENTAL_ANOMALY)
    } +
        if (report.thanoxIpc.state == ThanoxIpcState.MATCHED) 1 else 0
    val behaviorKinds = report.behaviorChecks.mapTo(mutableSetOf()) { it.kind }
    val complete = report.thanoxIpc.complete && behaviorKinds.containsAll(HmaCheckKind.entries) &&
        report.behaviorChecks.all { it.state == HmaCheckState.CONSISTENT }
    val value = when {
        hits > 0 || complete -> "$hits signal(s)"
        else -> "Incomplete"
    }
    return DangerousAppsHeaderFactModel(DangerousAppsHeaderFact.RUNTIME,
        value, when {
            hits > 0 -> DetectorStatus.warning()
            complete -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        })
}
