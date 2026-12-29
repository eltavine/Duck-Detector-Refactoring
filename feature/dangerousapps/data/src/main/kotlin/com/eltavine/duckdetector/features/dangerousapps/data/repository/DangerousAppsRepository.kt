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

package com.eltavine.duckdetector.features.dangerousapps.data.repository

import android.content.Context
import com.eltavine.duckdetector.capability.packageinventory.data.AndroidInstalledPackageInventoryReader
import com.eltavine.duckdetector.capability.packageinventory.data.PackageDataDirectoryProbe
import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageInventoryReader
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.features.dangerousapps.data.probes.CreatePackageContextZipProbe
import com.eltavine.duckdetector.features.dangerousapps.data.probes.OpenApkFdPackageProbe
import com.eltavine.duckdetector.features.dangerousapps.data.probes.OplusDebugPackageProbe
import com.eltavine.duckdetector.features.dangerousapps.data.probes.PackageChangeHistoryProbe
import com.eltavine.duckdetector.features.dangerousapps.data.probes.PackageInstallerExistenceProbe
import com.eltavine.duckdetector.features.dangerousapps.data.probes.SceneDebugfsContextProbe
import com.eltavine.duckdetector.features.dangerousapps.data.probes.SceneLoopbackProbe
import com.eltavine.duckdetector.features.dangerousapps.data.probes.ThanoxIpcProbe
import com.eltavine.duckdetector.features.dangerousapps.data.probes.hma.HmaBehaviorProbe
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppFinding
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppTarget
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsCatalog
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsIssue
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsStage
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethod
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.coroutines.cancellation.CancellationException

class DangerousAppsRepository(
    internal val context: Context,
    private val packageInventoryReader: InstalledPackageInventoryReader =
        AndroidInstalledPackageInventoryReader(context.applicationContext),
    private val nativeBridge: PackageDataDirectoryProbe = PackageDataDirectoryProbe(),
    private val createPackageContextZipProbe: CreatePackageContextZipProbe =
        CreatePackageContextZipProbe(context),
    private val openApkFdPackageProbe: OpenApkFdPackageProbe = OpenApkFdPackageProbe(),
    private val sceneDebugfsContextProbe: SceneDebugfsContextProbe = SceneDebugfsContextProbe(),
    private val sceneLoopbackProbe: SceneLoopbackProbe = SceneLoopbackProbe(),
    private val hmaBehaviorProbe: HmaBehaviorProbe = HmaBehaviorProbe(context),
    private val packageChangeHistoryProbe: PackageChangeHistoryProbe = PackageChangeHistoryProbe(context),
    private val thanoxIpcProbe: ThanoxIpcProbe = ThanoxIpcProbe(),
    private val packageInstallerExistenceProbe: PackageInstallerExistenceProbe =
        PackageInstallerExistenceProbe(context),
    private val oplusDebugPackageProbe: OplusDebugPackageProbe = OplusDebugPackageProbe(context),
) : DetectorScanner<DangerousAppsReport> {
    override suspend fun scan(): DangerousAppsReport = withContext(Dispatchers.IO) {
        runCatching { scanInternal() }
            .getOrElse { throwable ->
                if (throwable is CancellationException) throw throwable
                DangerousAppsReport.failed(
                    targets = DangerousAppsCatalog.targets,
                    message = throwable.message ?: "Dangerous app scan failed.",
                    issue = if (throwable.message == null) DangerousAppsIssue.ScanFailed else null,
                )
            }
    }

    private suspend fun scanInternal(): DangerousAppsReport {
        val targets = DangerousAppsCatalog.targets
        // History includes removed packages and must never corroborate current installation or hiding.
        val packageChangeHistory = packageChangeHistoryProbe.run(targets)
        val detectedApps = linkedMapOf<String, MutableFinding>()
        val issues = mutableListOf<String>()
        val issueDetails = mutableListOf<DangerousAppsIssue>()
        fun issue(explanation: DangerousAppsIssue) {
            issues += explanation.english()
            issueDetails += explanation
        }

        val packageInventory = PackageVisibilityChecker.inspect(packageInventoryReader)
        // Keep vendor records out of installed findings and the HMA corroboration input.
        val oplusDebugPackages = oplusDebugPackageProbe.run(
            packageInventory.visibility, packageInventory.suspiciouslyLow, packageInventory.packageNames,
        )
        val installedPackages = packageInventory.packageNames
        val packageManagerVisibleCount = installedPackages.size
        val packageVisibility = packageInventory.visibility
        val suspiciousLowPmInventory = packageInventory.suspiciouslyLow
        val suspiciousSharedStorageDenied = detectSharedStorageBaselineDenied()

        if (packageVisibility == DangerousPackageVisibility.RESTRICTED) {
            issue(DangerousAppsIssue.VisibilityRestricted)
        }
        packageInventory.issue?.let(issues::add)
        packageInventory.issueDetail?.let(issueDetails::add)
        if (suspiciousLowPmInventory) {
            issue(DangerousAppsIssue.LowVisibleInventory(packageManagerVisibleCount))
        }
        if (suspiciousSharedStorageDenied) {
            issue(DangerousAppsIssue.SharedStorageDenied)
        }

        if (packageVisibility == DangerousPackageVisibility.FULL) {
            targets.forEach { target ->
                if (target.packageName in installedPackages) {
                    appendMethod(
                        detectedApps = detectedApps,
                        target = target,
                        method = DangerousDetectionMethod(DangerousDetectionMethodKind.PACKAGE_MANAGER),
                    )
                }
            }
        }

        createPackageContextZipProbe
            .run(targets.mapTo(linkedSetOf()) { it.packageName })
            .detectedPackages
            .forEach { packageName ->
                appendMethod(
                    detectedApps = detectedApps,
                    packageName = packageName,
                    method = DangerousDetectionMethod(
                        DangerousDetectionMethodKind.CREATE_PACKAGE_CONTEXT_ZIP,
                    ),
                )
            }

        openApkFdPackageProbe
            .run(targets.mapTo(linkedSetOf()) { it.packageName })
            .detectedPackages
            .forEach { packageName ->
                appendMethod(
                    detectedApps = detectedApps,
                    packageName = packageName,
                    method = DangerousDetectionMethod(DangerousDetectionMethodKind.OPEN_APK_FD),
                )
            }

        val packageInstallerProbeTargets = if (packageVisibility == DangerousPackageVisibility.FULL) {
            targets.map { it.packageName }.filter { it !in installedPackages }
        } else {
            targets.map { it.packageName }
        }
        val packageInstallerOutcome = packageInstallerExistenceProbe.run(packageInstallerProbeTargets)
        packageInstallerOutcome.detectedPackages.forEach { packageName ->
            appendMethod(
                detectedApps = detectedApps,
                packageName = packageName,
                method = DangerousDetectionMethod(DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION),
            )
        }
        packageInstallerOutcome.issue?.let(issues::add)

        enumerateAndroidDirsByListing().forEach { packageName ->
            appendMethod(
                detectedApps = detectedApps,
                packageName = packageName,
                method = DangerousDetectionMethod(DangerousDetectionMethodKind.DIRECTORY_LISTING),
            )
        }

        enumerateAndroidDirsByZeroWidthBypass().forEach { packageName ->
            appendMethod(
                detectedApps = detectedApps,
                packageName = packageName,
                method = DangerousDetectionMethod(DangerousDetectionMethodKind.ZWC_BYPASS),
            )
        }

        enumerateAndroidDirsByIgnorableCodePoints().forEach { packageName ->
            appendMethod(
                detectedApps = detectedApps,
                packageName = packageName,
                method = DangerousDetectionMethod(DangerousDetectionMethodKind.IGNORABLE_CODEPOINT_BYPASS),
            )
        }

        targets.forEach { target ->
            if (checkFuseDataPath(target.packageName)) {
                appendMethod(
                    detectedApps = detectedApps,
                    target = target,
                    method = DangerousDetectionMethod(DangerousDetectionMethodKind.FUSE_STAT),
                )
            }
        }

        val nativeDataDirectories = nativeBridge.statPackages(targets.map { it.packageName })
        nativeDataDirectories?.forEach { packageName ->
            appendMethod(
                detectedApps = detectedApps,
                packageName = packageName,
                method = DangerousDetectionMethod(DangerousDetectionMethodKind.NATIVE_DATA_STAT),
            )
        }
        if (nativeDataDirectories == null) {
            issue(DangerousAppsIssue.NativeStatUnavailable)
        }

        DangerousAppsCatalog.specialPathDetection.forEach { (path, packageName) ->
            if (checkPathExists(path)) {
                appendMethod(
                    detectedApps = detectedApps,
                    packageName = packageName,
                    method = DangerousDetectionMethod(
                        kind = DangerousDetectionMethodKind.SPECIAL_PATH,
                        detail = path,
                        hmaEligible = path !in DangerousAppsCatalog.excludedPathsForHmaInference,
                    ),
                )
            }
        }

        val thanoxIpc = thanoxIpcProbe.run()

        if (isAccessibilityServiceEnabled(SCENE_PACKAGE)) {
            appendMethod(
                detectedApps = detectedApps,
                packageName = SCENE_PACKAGE,
                method = DangerousDetectionMethod(DangerousDetectionMethodKind.ACCESSIBILITY_SERVICE),
            )
        }

        sceneLoopbackProbe.probe()
            .takeIf { it.detected }
            ?.let { result ->
                appendMethod(
                    detectedApps = detectedApps,
                    packageName = SCENE_PACKAGE,
                    method = DangerousDetectionMethod(
                        kind = DangerousDetectionMethodKind.SCENE_LOOPBACK,
                        detail = result.detail,
                    ),
                )
            }

        detectSceneDebugfsMount()?.let { markerPath ->
            appendMethod(
                detectedApps = detectedApps,
                packageName = SCENE_PACKAGE,
                method = DangerousDetectionMethod(
                    kind = DangerousDetectionMethodKind.SPECIAL_PATH,
                    detail = markerPath,
                ),
            )
        }

        sceneDebugfsContextProbe.probe()
            .takeIf { it.detected }
            ?.let { result ->
                appendMethod(
                    detectedApps = detectedApps,
                    packageName = SCENE_PACKAGE,
                    method = DangerousDetectionMethod(
                        kind = DangerousDetectionMethodKind.SCENE_DEBUGFS_CONTEXT,
                        detail = result.detail,
                    ),
                )
            }

        if (detectSceneBroadcast()) {
            appendMethod(
                detectedApps = detectedApps,
                packageName = SCENE_PACKAGE,
                method = DangerousDetectionMethod(DangerousDetectionMethodKind.SCENE_BROADCAST),
            )
        }

        val findings = buildFindings(detectedApps)
        val hiddenFromPackageManager = hiddenPackageFindings(findings, installedPackages, packageVisibility)

        val behaviorChecks = hmaBehaviorProbe.run(
            packages = targets.map { it.packageName }.filter { it !in installedPackages },
            visibility = packageVisibility,
            corroboratedPackages = hiddenFromPackageManager.mapTo(linkedSetOf()) { it.target.packageName },
        )

        return DangerousAppsReport(
            stage = DangerousAppsStage.READY,
            packageVisibility = packageVisibility,
            packageManagerVisibleCount = packageManagerVisibleCount,
            suspiciousLowPmInventory = suspiciousLowPmInventory,
            suspiciousSharedStorageDenied = suspiciousSharedStorageDenied,
            targets = targets,
            findings = findings,
            hiddenFromPackageManager = hiddenFromPackageManager,
            probesRan = buildProbeList(
                packageVisibility = packageVisibility,
                nativeDataStatRan = nativeDataDirectories != null,
                packageInstallerRan = packageInstallerOutcome.report.state in setOf(
                    PackageInstallerProbeState.AVAILABLE,
                    PackageInstallerProbeState.PARTIAL,
                    PackageInstallerProbeState.CONTROL_MISMATCH,
                    PackageInstallerProbeState.UNAVAILABLE,
                ),
            ),
            issues = issues,
            issueDetails = issueDetails,
            behaviorChecks = behaviorChecks,
            packageChangeHistory = packageChangeHistory,
            thanoxIpc = thanoxIpc,
            packageInstallerProbe = packageInstallerOutcome.report,
            oplusDebugPackages = oplusDebugPackages,
        )
    }

    private fun buildFindings(
        detectedApps: Map<String, MutableFinding>,
    ): List<DangerousAppFinding> {
        return DangerousAppsCatalog.targets.mapNotNull { target ->
            detectedApps[target.packageName]?.let { finding ->
                DangerousAppFinding(
                    target = target,
                    methods = finding.methods.sortedWith(
                        compareBy<DangerousDetectionMethod>(
                            { it.kind.ordinal },
                            { it.displayText }),
                    ),
                )
            }
        }
    }

    private fun buildProbeList(
        packageVisibility: DangerousPackageVisibility,
        nativeDataStatRan: Boolean,
        packageInstallerRan: Boolean,
    ): List<DangerousDetectionMethodKind> {
        return buildList {
            if (packageVisibility == DangerousPackageVisibility.FULL) {
                add(DangerousDetectionMethodKind.PACKAGE_MANAGER)
            }
            add(DangerousDetectionMethodKind.CREATE_PACKAGE_CONTEXT_ZIP)
            add(DangerousDetectionMethodKind.OPEN_APK_FD)
            if (packageInstallerRan) add(DangerousDetectionMethodKind.PACKAGE_INSTALLER_SESSION)
            add(DangerousDetectionMethodKind.DIRECTORY_LISTING)
            add(DangerousDetectionMethodKind.ZWC_BYPASS)
            add(DangerousDetectionMethodKind.IGNORABLE_CODEPOINT_BYPASS)
            add(DangerousDetectionMethodKind.FUSE_STAT)
            if (nativeDataStatRan) add(DangerousDetectionMethodKind.NATIVE_DATA_STAT)
            add(DangerousDetectionMethodKind.SPECIAL_PATH)
            add(DangerousDetectionMethodKind.SCENE_LOOPBACK)
            add(DangerousDetectionMethodKind.SCENE_DEBUGFS_CONTEXT)
            add(DangerousDetectionMethodKind.SCENE_BROADCAST)
            add(DangerousDetectionMethodKind.THANOX_IPC)
            add(DangerousDetectionMethodKind.ACCESSIBILITY_SERVICE)
        }
    }

    private fun appendMethod(
        detectedApps: MutableMap<String, MutableFinding>,
        target: DangerousAppTarget,
        method: DangerousDetectionMethod,
    ) {
        detectedApps
            .getOrPut(target.packageName) { MutableFinding(target) }
            .methods
            .add(method)
    }

    private fun appendMethod(
        detectedApps: MutableMap<String, MutableFinding>,
        packageName: String,
        method: DangerousDetectionMethod,
    ) {
        val target = DangerousAppsCatalog.targetByPackage[packageName] ?: return
        appendMethod(detectedApps, target, method)
    }

    private data class MutableFinding(
        val target: DangerousAppTarget,
        val methods: LinkedHashSet<DangerousDetectionMethod> = linkedSetOf(),
    )

    companion object {
        private const val SCENE_PACKAGE = "com.omarea.vtools"
    }
}
