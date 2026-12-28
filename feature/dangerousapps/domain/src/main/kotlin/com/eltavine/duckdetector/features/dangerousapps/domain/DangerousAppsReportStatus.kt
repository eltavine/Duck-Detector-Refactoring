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

package com.eltavine.duckdetector.features.dangerousapps.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.DomainVerdict

fun DangerousAppsReport.toPackedDomainVerdict(): Int = when (stage) {
    DangerousAppsStage.LOADING -> DomainVerdict.SUPPORT
    DangerousAppsStage.FAILED -> DomainVerdict.ERROR
    DangerousAppsStage.READY -> when {
        hiddenCount > 0 -> DomainVerdict.DANGER
        behaviorChecks.any { it.state == HmaCheckState.INCONSISTENT } -> DomainVerdict.WARNING
        behaviorChecks.any { it.state == HmaCheckState.TIMING_ANOMALY } -> DomainVerdict.WARNING
        behaviorChecks.any { it.state == HmaCheckState.EXPERIMENTAL_ANOMALY } -> DomainVerdict.WARNING
        detectedCount > 0 -> DomainVerdict.WARNING
        thanoxIpc.state == ThanoxIpcState.MATCHED -> DomainVerdict.WARNING
        suspiciousSharedStorageDenied -> DomainVerdict.WARNING
        suspiciousLowPmInventory -> DomainVerdict.WARNING
        oplusDebugPackages.needsReview -> DomainVerdict.WARNING
        packageVisibility == DangerousPackageVisibility.RESTRICTED -> DomainVerdict.ERROR
        packageVisibility == DangerousPackageVisibility.UNKNOWN -> DomainVerdict.SUPPORT
        behaviorChecks.any { it.state != HmaCheckState.CONSISTENT } -> DomainVerdict.SUPPORT
        !thanoxIpc.complete -> DomainVerdict.SUPPORT
        packageInstallerProbe.incomplete -> DomainVerdict.SUPPORT
        packageChangeHistory.state != PackageChangeHistoryState.AVAILABLE -> DomainVerdict.SUPPORT
        packageChangeHistory.matchedTargets.isNotEmpty() -> DomainVerdict.SUPPORT
        oplusDebugPackages.incomplete -> DomainVerdict.SUPPORT
        else -> DomainVerdict.ALL_CLEAR
    }
}

fun DangerousAppsReport.toDetectorStatus(): DetectorStatus = DomainVerdict.toStatus(toPackedDomainVerdict())
