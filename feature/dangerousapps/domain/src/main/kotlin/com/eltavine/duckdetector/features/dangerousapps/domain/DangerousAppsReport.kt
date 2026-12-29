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

enum class DangerousAppsStage {
    LOADING,
    READY,
    FAILED,
}

enum class DangerousPackageVisibility {
    UNKNOWN,
    FULL,
    RESTRICTED,
}

enum class DangerousDetectionMethodKind(
    val label: String,
) {
    PACKAGE_MANAGER("PackageManager"),
    CREATE_PACKAGE_CONTEXT_ZIP("createPackageContext + ZipFile"),
    OPEN_APK_FD("Open APK FD"),
    DIRECTORY_LISTING("Android/data Directory Listing"),
    ZWC_BYPASS("Android/data ZWC Bypass"),
    IGNORABLE_CODEPOINT_BYPASS("Android/data Ignorable CodePoint Bypass"),
    FUSE_STAT("FUSE stat"),
    NATIVE_DATA_STAT("Native /data/data stat"),
    SPECIAL_PATH("Special path"),
    SCENE_LOOPBACK("Scene loopback"),
    SCENE_DEBUGFS_CONTEXT("Scene debugfs context"),
    THANOX_IPC("Thanox runtime IPC"),
    ACCESSIBILITY_SERVICE("Accessibility Service"),
    SCENE_BROADCAST("Scene broadcast"),
    PACKAGE_INSTALLER_SESSION("PackageInstaller session validation"),
}

data class DangerousAppTarget(
    val packageName: String,
    val appName: String,
    val category: DangerousAppCategory,
)

data class DangerousDetectionMethod(
    val kind: DangerousDetectionMethodKind,
    val detail: String? = null,
    val hmaEligible: Boolean = true,
) {
    val displayText: String
        get() = detail ?: kind.label
}

data class DangerousAppFinding(
    val target: DangerousAppTarget,
    val methods: List<DangerousDetectionMethod>,
)

data class DangerousAppsReport(
    val stage: DangerousAppsStage,
    val packageVisibility: DangerousPackageVisibility,
    val packageManagerVisibleCount: Int,
    val suspiciousLowPmInventory: Boolean,
    val suspiciousSharedStorageDenied: Boolean,
    val targets: List<DangerousAppTarget>,
    val findings: List<DangerousAppFinding>,
    val hiddenFromPackageManager: List<DangerousAppFinding>,
    val probesRan: List<DangerousDetectionMethodKind>,
    val issues: List<String> = emptyList(),
    val issueDetails: List<DangerousAppsIssue> = emptyList(),
    val behaviorChecks: List<HmaBehaviorCheck> = emptyList(),
    val packageChangeHistory: PackageChangeHistory = PackageChangeHistory(
        PackageChangeHistoryState.NOT_COLLECTED,
    ),
    val thanoxIpc: ThanoxIpcReport = ThanoxIpcReport(ThanoxIpcState.NOT_COLLECTED),
    val packageInstallerProbe: PackageInstallerProbeReport = PackageInstallerProbeReport(),
    val oplusDebugPackages: OplusDebugPackages = OplusDebugPackages(),
) {
    val detectedCount: Int
        get() = findings.size

    val hiddenCount: Int
        get() = hiddenFromPackageManager.size

    companion object {
        fun loading(targets: List<DangerousAppTarget>): DangerousAppsReport {
            return DangerousAppsReport(
                stage = DangerousAppsStage.LOADING,
                packageVisibility = DangerousPackageVisibility.UNKNOWN,
                packageManagerVisibleCount = 0,
                suspiciousLowPmInventory = false,
                suspiciousSharedStorageDenied = false,
                targets = targets,
                findings = emptyList(),
                hiddenFromPackageManager = emptyList(),
                probesRan = emptyList(),
            )
        }

        fun failed(
            targets: List<DangerousAppTarget>,
            message: String,
            issue: DangerousAppsIssue? = null,
        ): DangerousAppsReport {
            return DangerousAppsReport(
                stage = DangerousAppsStage.FAILED,
                packageVisibility = DangerousPackageVisibility.UNKNOWN,
                packageManagerVisibleCount = 0,
                suspiciousLowPmInventory = false,
                suspiciousSharedStorageDenied = false,
                targets = targets,
                findings = emptyList(),
                hiddenFromPackageManager = emptyList(),
                probesRan = emptyList(),
                issues = listOf(message),
                issueDetails = listOfNotNull(issue),
            )
        }
    }
}
