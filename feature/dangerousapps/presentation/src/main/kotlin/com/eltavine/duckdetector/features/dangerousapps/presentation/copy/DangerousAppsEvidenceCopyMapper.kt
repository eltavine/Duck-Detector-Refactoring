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
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsStage
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeState
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import com.eltavine.duckdetector.features.dangerousapps.domain.toDetectorStatus
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsDetailRowCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.packageHitMethods
import com.eltavine.duckdetector.features.dangerousapps.presentation.packageInstallerMethodStatus

internal data class DangerousAppsRuntimeHeaderCopy(
    val value: UiText,
    val status: DetectorStatus,
)

internal fun dangerousAppsVisibilityStatus(report: DangerousAppsReport): DetectorStatus =
    when (report.packageVisibility) {
        DangerousPackageVisibility.FULL -> if (report.suspiciousLowPmInventory) {
            DetectorStatus.warning()
        } else {
            DetectorStatus.allClear()
        }
        DangerousPackageVisibility.RESTRICTED -> DetectorStatus.info(InfoKind.ERROR)
        DangerousPackageVisibility.UNKNOWN -> DetectorStatus.info(InfoKind.SUPPORT)
    }

internal fun dangerousAppsRuntimeHeaderCopy(report: DangerousAppsReport): DangerousAppsRuntimeHeaderCopy {
    val hits = report.behaviorChecks.count {
        it.state in setOf(HmaCheckState.INCONSISTENT, HmaCheckState.TIMING_ANOMALY, HmaCheckState.EXPERIMENTAL_ANOMALY)
    } + if (report.thanoxIpc.state == ThanoxIpcState.MATCHED) 1 else 0
    val behaviorKinds = report.behaviorChecks.mapTo(mutableSetOf()) { it.kind }
    val complete = report.thanoxIpc.complete && behaviorKinds.containsAll(HmaCheckKind.entries) &&
        report.behaviorChecks.all { it.state == HmaCheckState.CONSISTENT }
    return DangerousAppsRuntimeHeaderCopy(
        value = if (hits > 0 || complete) {
            plural(DangerousAppsCopyKey.HEADER_RUNTIME_SIGNALS, hits, count(hits))
        } else {
            message(DangerousAppsCopyKey.VALUE_INCOMPLETE)
        },
        status = when {
            hits > 0 -> DetectorStatus.warning()
            complete -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        },
    )
}

internal fun dangerousAppsContextRowsCopy(report: DangerousAppsReport): List<DangerousAppsDetailRowCopy> {
    if (report.stage != DangerousAppsStage.READY) {
        return listOf(
            DangerousAppsDetailRowCopy(
                label = message(DangerousAppsCopyKey.CONTEXT_SCAN),
                value = message(
                    if (report.stage == DangerousAppsStage.LOADING) {
                        DangerousAppsCopyKey.VALUE_PENDING
                    } else {
                        DangerousAppsCopyKey.CONTEXT_FAILED
                    },
                ),
                status = report.toDetectorStatus(),
                detail = dangerousAppsIssueSummaryCopy(report),
            ),
        )
    }
    val categories = report.findings.map { it.target.category }.distinct()
    val categoryLabels = categories.map { category -> message(category.copyKey()) }
    val categoryValue = when {
        categoryLabels.isEmpty() -> message(DangerousAppsCopyKey.VALUE_NONE)
        categoryLabels.size <= 3 -> joinCopy(categoryLabels)
        else -> joinCopyPlus(categoryLabels.take(3), categoryLabels.size - 3)
    }
    val probes = report.probesRan
    val probeLabels = probes.map { method -> message(method.copyKey()) }
    val probeValue = when {
        probeLabels.isEmpty() -> message(DangerousAppsCopyKey.VALUE_NOT_REPORTED)
        probeLabels.size <= 4 -> joinCopy(probeLabels)
        else -> joinCopyPlus(probeLabels.take(4), probeLabels.size - 4)
    }
    val visibilityStatus = dangerousAppsVisibilityStatus(report)
    return buildList {
        add(
            DangerousAppsDetailRowCopy(
                label = message(DangerousAppsCopyKey.CONTEXT_INVENTORY),
                value = plural(
                    DangerousAppsCopyKey.CONTEXT_INVENTORY_PACKAGES,
                    report.targets.size,
                    count(report.targets.size),
                ),
                status = DetectorStatus.allClear(),
            ),
        )
        add(
            DangerousAppsDetailRowCopy(
                label = message(DangerousAppsCopyKey.CONTEXT_PACKAGE_MANAGER),
                value = message(
                    when (report.packageVisibility) {
                        DangerousPackageVisibility.FULL -> DangerousAppsCopyKey.VISIBILITY_FULL
                        DangerousPackageVisibility.RESTRICTED -> DangerousAppsCopyKey.VISIBILITY_RESTRICTED
                        DangerousPackageVisibility.UNKNOWN -> DangerousAppsCopyKey.VISIBILITY_UNKNOWN
                    },
                ),
                status = visibilityStatus,
            ),
        )
        add(
            DangerousAppsDetailRowCopy(
                label = message(DangerousAppsCopyKey.CONTEXT_VISIBLE_PACKAGES),
                value = if (report.packageManagerVisibleCount > 0) {
                    message(DangerousAppsCopyKey.VALUE_COUNT, count(report.packageManagerVisibleCount))
                } else {
                    message(DangerousAppsCopyKey.VALUE_UNAVAILABLE)
                },
                status = if (report.packageManagerVisibleCount > 0) {
                    visibilityStatus
                } else {
                    DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
        )
        add(
            DangerousAppsDetailRowCopy(
                label = message(DangerousAppsCopyKey.CONTEXT_CATEGORIES),
                value = categoryValue,
                status = if (report.findings.isNotEmpty()) {
                    DetectorStatus.warning()
                } else {
                    DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
        )
        add(
            DangerousAppsDetailRowCopy(
                label = message(DangerousAppsCopyKey.CONTEXT_PROBE_FAMILIES),
                value = probeValue,
                status = DetectorStatus.allClear(),
                detail = probeLabels.takeIf { it.isNotEmpty() }?.let(::joinCopy),
            ),
        )
        if (report.suspiciousSharedStorageDenied) {
            add(
                DangerousAppsDetailRowCopy(
                    label = message(DangerousAppsCopyKey.CONTEXT_SHARED_STORAGE_BASELINE),
                    value = message(DangerousAppsCopyKey.CONTEXT_SHARED_STORAGE_ACCESS_DENIED),
                    status = DetectorStatus.warning(),
                    detail = message(DangerousAppsCopyKey.CONTEXT_SHARED_STORAGE_DETAIL),
                ),
            )
        }
        if (report.issues.isNotEmpty()) {
            add(
                DangerousAppsDetailRowCopy(
                    label = message(DangerousAppsCopyKey.CONTEXT_SCAN_ISSUES),
                    value = message(DangerousAppsCopyKey.VALUE_COUNT, count(report.issues.size)),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                    detail = dangerousAppsIssuesCopy(report),
                ),
            )
        }
    }
}

internal fun dangerousAppsImpactRowCopy(report: DangerousAppsReport): DangerousAppsDetailRowCopy =
    DangerousAppsDetailRowCopy(
        label = message(DangerousAppsCopyKey.IMPACT_LABEL),
        value = message(
            when {
                report.stage != DangerousAppsStage.READY -> DangerousAppsCopyKey.IMPACT_VALUE_INCOMPLETE
                report.hiddenCount > 0 -> DangerousAppsCopyKey.IMPACT_VALUE_PACKAGE_VISIBILITY_MISMATCH
                report.behaviorChecks.any {
                    it.state in setOf(HmaCheckState.INCONSISTENT, HmaCheckState.TIMING_ANOMALY)
                } -> DangerousAppsCopyKey.IMPACT_VALUE_BEHAVIOR_EVIDENCE
                report.behaviorChecks.any { it.state == HmaCheckState.EXPERIMENTAL_ANOMALY } ->
                    DangerousAppsCopyKey.IMPACT_VALUE_EXPERIMENTAL_UID
                report.detectedCount > 0 -> DangerousAppsCopyKey.IMPACT_VALUE_CATALOG_PRESENCE
                report.thanoxIpc.state == ThanoxIpcState.MATCHED ->
                    DangerousAppsCopyKey.IMPACT_VALUE_RUNTIME_SERVICE_PRESENCE
                report.oplusDebugPackages.visibilityMismatch ->
                    DangerousAppsCopyKey.IMPACT_VALUE_PACKAGE_VISIBILITY_MISMATCH
                report.oplusDebugPackages.needsReview -> DangerousAppsCopyKey.OPLUS_MATCH
                else -> DangerousAppsCopyKey.IMPACT_VALUE_AVAILABLE_ONLY
            },
        ),
        status = report.toDetectorStatus(),
        detail = message(DangerousAppsCopyKey.IMPACT_DETAIL),
    )

internal fun dangerousAppsMethodRowsCopy(report: DangerousAppsReport): List<DangerousAppsDetailRowCopy> {
    if (report.stage != DangerousAppsStage.READY) {
        return listOf(
            DangerousAppsDetailRowCopy(
                label = message(DangerousAppsCopyKey.METHOD_PACKAGE_BEHAVIOR_PROBES),
                value = message(
                    if (report.stage == DangerousAppsStage.LOADING) {
                        DangerousAppsCopyKey.VALUE_PENDING
                    } else {
                        DangerousAppsCopyKey.VALUE_UNAVAILABLE
                    },
                ),
                status = report.toDetectorStatus(),
            ),
        )
    }
    val probeRows = report.packageHitMethods()
        .map { method -> probeRowCopy(report, method) }
    val thanoxRow = thanoxRowCopy(report.thanoxIpc)
    val behaviorRows = report.behaviorChecks.map { check ->
        DangerousAppsDetailRowCopy(
            label = message(check.kind.copyKey()),
            value = message(check.state.copyKey()),
            status = when (check.state) {
                HmaCheckState.INCONSISTENT, HmaCheckState.TIMING_ANOMALY,
                HmaCheckState.EXPERIMENTAL_ANOMALY -> DetectorStatus.warning()
                HmaCheckState.CONSISTENT -> DetectorStatus.allClear()
                HmaCheckState.UNAVAILABLE -> DetectorStatus.info(InfoKind.ERROR)
                HmaCheckState.UNSUPPORTED, HmaCheckState.INCONCLUSIVE,
                HmaCheckState.PERMISSION_LIMITED, HmaCheckState.PARTIAL -> DetectorStatus.info(InfoKind.SUPPORT)
            },
            detail = check.explanation?.copyText() ?: raw(check.detail),
            detailAppendix = buildList {
                if (check.packages.isNotEmpty()) {
                    add(
                        message(
                            DangerousAppsCopyKey.DETAIL_PACKAGES,
                            nested(joinCopy(check.packages.map(::raw))),
                        ),
                    )
                }
                if (check.uids.isNotEmpty()) {
                    add(
                        message(
                            DangerousAppsCopyKey.DETAIL_UIDS,
                            nested(joinCopy(check.uids.map { uid -> raw(uid.toString()) })),
                        ),
                    )
                }
            },
        )
    }
    return probeRows + thanoxRow + listOfNotNull(packageInstallerRowCopy(report)) +
        oplusDebugPackagesRowsCopy(report.oplusDebugPackages) + behaviorRows
}

private fun packageInstallerRowCopy(report: DangerousAppsReport): DangerousAppsDetailRowCopy? {
    val probe = report.packageInstallerProbe
    val checked = count(probe.evaluatedTargets)
    val total = count(probe.totalTargets)
    val (value, detail) = when (probe.state) {
        PackageInstallerProbeState.NOT_COLLECTED -> return null
        PackageInstallerProbeState.AVAILABLE ->
            message(DangerousAppsCopyKey.INSTALLER_AVAILABLE, checked, total) to
                message(DangerousAppsCopyKey.INSTALLER_DETAIL_AVAILABLE, checked)
        PackageInstallerProbeState.PARTIAL ->
            message(DangerousAppsCopyKey.INSTALLER_PARTIAL, checked, total) to
                message(DangerousAppsCopyKey.INSTALLER_DETAIL_PARTIAL, checked, total, count(probe.failedTargets))
        PackageInstallerProbeState.CONTROL_MISMATCH ->
            message(DangerousAppsCopyKey.INSTALLER_CONTROL_MISMATCH) to
                message(DangerousAppsCopyKey.INSTALLER_DETAIL_CONTROL_MISMATCH)
        PackageInstallerProbeState.UNAVAILABLE ->
            message(DangerousAppsCopyKey.VALUE_UNAVAILABLE) to message(DangerousAppsCopyKey.INSTALLER_DETAIL_UNAVAILABLE)
        PackageInstallerProbeState.UNSUPPORTED ->
            message(DangerousAppsCopyKey.INSTALLER_UNSUPPORTED) to message(DangerousAppsCopyKey.INSTALLER_DETAIL_UNSUPPORTED)
    }
    return DangerousAppsDetailRowCopy(
        label = message(DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION.copyKey()),
        value = value,
        status = report.packageInstallerMethodStatus(),
        detail = detail,
    )
}

private fun probeRowCopy(
    report: DangerousAppsReport,
    method: DangerousDetectionMethodKind,
): DangerousAppsDetailRowCopy {
    val hits = report.findings.count { finding -> finding.methods.any { it.kind == method } }
    val hidden = report.hiddenFromPackageManager.any { finding ->
        finding.methods.any { it.kind == method && it.hmaEligible }
    }
    return DangerousAppsDetailRowCopy(
        label = message(method.copyKey()),
        value = plural(DangerousAppsCopyKey.METHOD_HITS, hits, count(hits)),
        status = when {
            hidden -> DetectorStatus.danger()
            hits > 0 -> DetectorStatus.warning()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        },
        detail = message(DangerousAppsCopyKey.METHOD_PROBE_DETAIL),
    )
}

private fun thanoxRowCopy(report: ThanoxIpcReport): DangerousAppsDetailRowCopy {
    val status = when (report.state) {
        ThanoxIpcState.MATCHED -> DetectorStatus.warning()
        ThanoxIpcState.NOT_OBSERVED -> DetectorStatus.allClear()
        ThanoxIpcState.UNAVAILABLE -> DetectorStatus.info(InfoKind.ERROR)
        ThanoxIpcState.NOT_COLLECTED, ThanoxIpcState.INCONCLUSIVE -> DetectorStatus.info(InfoKind.SUPPORT)
    }
    return DangerousAppsDetailRowCopy(
        label = message(DangerousAppsCopyKey.METHOD_THANOX_IPC),
        value = message(
            when (report.state) {
                ThanoxIpcState.NOT_COLLECTED -> DangerousAppsCopyKey.THANOX_NOT_COLLECTED
                ThanoxIpcState.NOT_OBSERVED -> DangerousAppsCopyKey.THANOX_NOT_OBSERVED
                ThanoxIpcState.MATCHED -> DangerousAppsCopyKey.THANOX_MATCHED
                ThanoxIpcState.UNAVAILABLE -> DangerousAppsCopyKey.VALUE_UNAVAILABLE
                ThanoxIpcState.INCONCLUSIVE -> DangerousAppsCopyKey.THANOX_INCONCLUSIVE
            },
        ),
        status = status,
        detail = report.detailKind?.copyText() ?: message(
            when (report.state) {
                ThanoxIpcState.NOT_COLLECTED -> DangerousAppsCopyKey.THANOX_DETAIL_NOT_COLLECTED
                ThanoxIpcState.NOT_OBSERVED -> DangerousAppsCopyKey.THANOX_DETAIL_NOT_OBSERVED
                ThanoxIpcState.MATCHED -> DangerousAppsCopyKey.THANOX_DETAIL_MATCHED
                ThanoxIpcState.UNAVAILABLE -> DangerousAppsCopyKey.THANOX_DETAIL_UNAVAILABLE
                ThanoxIpcState.INCONCLUSIVE -> DangerousAppsCopyKey.THANOX_DETAIL_INCONCLUSIVE
            },
        ),
        detailAppendix = buildList {
            report.observedDescriptor?.let { descriptor ->
                add(message(DangerousAppsCopyKey.THANOX_RETURNED_INTERFACE, rawArg(descriptor)))
            }
            report.detail?.let { rawDetail ->
                if (report.detailKind == null) add(raw(rawDetail))
            }
        },
    )
}

internal fun dangerousAppsIssueSummaryCopy(report: DangerousAppsReport): UiText? =
    report.issueDetails.firstOrNull()?.copyText() ?: report.issues.firstOrNull()?.let(::raw)

internal fun dangerousAppsIssuesCopy(report: DangerousAppsReport): UiText? {
    if (report.issues.isEmpty()) return null
    if (report.issueDetails.size != report.issues.size) return raw(report.issues.joinToString("\n"))
    return report.issueDetails
        .map { it.copyText() }
        .reduce { accumulated, item ->
            message(DangerousAppsCopyKey.LIST_JOIN_LINES, nested(accumulated), nested(item))
        }
}
