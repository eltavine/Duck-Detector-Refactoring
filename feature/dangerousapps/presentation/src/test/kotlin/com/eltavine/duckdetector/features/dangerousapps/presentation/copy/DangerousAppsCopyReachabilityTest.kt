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

import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppFinding
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.ACCESSIBILITY_SERVICE
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.PACKAGE_MANAGER
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.SCENE_BROADCAST
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.THANOX_IPC
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility.FULL
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility.RESTRICTED
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility.UNKNOWN
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusComparisonLimit
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusDebugPackages
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusQueryScope
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusSettingState
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistory
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState.AVAILABLE
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState.INVALID_RESPONSE
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState.NOT_COLLECTED
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState.PERMISSION_DENIED
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState.UNAVAILABLE
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeReport
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeState
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DangerousAppsCopyReachabilityTest {

    private val mapper = DangerousAppsCardCopyMapper()
    private val allCategories = DangerousAppCategory.entries.mapIndexed { index, category ->
        target("App$index", category, "pkg.$index")
    }

    @Test
    fun `every declared dangerousapps copy key is reachable from report copy`() {
        val keys = reports().flatMap { report -> mapper.map(report).allKeys() }.toSet()
        val missing = DangerousAppsCopyKey.entries.toSet() - keys
        assertTrue("Copy keys not produced by any mapped branch: $missing", missing.isEmpty())
        assertEquals(DangerousAppsCopyKey.entries.toSet(), keys)
    }

    @Test
    fun `representative full report emits no undeclared key and only typed copy`() {
        val card = mapper.map(fullReport())
        assertEquals(emptySet<DangerousAppsCopyKey>(), card.allKeys().toSet() - DangerousAppsCopyKey.entries.toSet())
        assertTrue(card.allTexts().isNotEmpty())
    }

    private fun reports(): List<DangerousAppsReport> {
        val loading = DangerousAppsReport.loading(allCategories)
        val failedFallback = DangerousAppsReport.failed(allCategories, "raw failure").copy(issues = emptyList())
        val clean = readyReport(
            behavior = HmaCheckKind.entries.map { check(it, HmaCheckState.CONSISTENT) },
        )
        val restrictedZero = readyReport(
            visibility = RESTRICTED,
            targets = allCategories.take(2),
            history = PackageChangeHistory(AVAILABLE),
        )
        val restrictedVisible = readyReport(
            visibility = RESTRICTED,
            targets = allCategories.take(2),
            visibleCount = 2,
        )
        val unknownIssues = readyReport(visibility = UNKNOWN, visibleCount = 3, issues = listOf("raw issue"))
        val unknownFallback = readyReport(visibility = UNKNOWN, visibleCount = 0)
        val sharedOnly = readyReport(sharedDenied = true)
        val lowPmOnly = readyReport(lowPm = true, visibleCount = 3)
        val findingsOnly = readyReport(
            targets = allCategories.take(2),
            findings = listOf(
                finding(allCategories[0], PACKAGE_MANAGER),
                finding(allCategories[1], PACKAGE_MANAGER),
            ),
        )
        val findingsLowPm = readyReport(
            targets = allCategories.take(1),
            findings = listOf(finding(allCategories[0], PACKAGE_MANAGER)),
            lowPm = true,
            visibleCount = 5,
        )
        val behaviorInconsistent = readyReport(
            behavior = listOf(check(HmaCheckKind.UID_TASK_VISIBILITY, HmaCheckState.INCONSISTENT)),
        )
        val behaviorInputMethod = readyReport(
            behavior = listOf(
                check(HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY, HmaCheckState.INCONSISTENT),
            ),
        )
        val behaviorTiming = readyReport(
            behavior = listOf(check(HmaCheckKind.BROADCAST_RESULT_COMPLETION, HmaCheckState.TIMING_ANOMALY)),
        )
        val behaviorExperimental = readyReport(
            behavior = listOf(
                check(HmaCheckKind.UID_PERMISSION_VISIBILITY, HmaCheckState.EXPERIMENTAL_ANOMALY),
            ),
        )
        val behaviorIncomplete = readyReport(
            behavior = listOf(check(HmaCheckKind.SECCOMP_UID_FILTER, HmaCheckState.PERMISSION_LIMITED)),
        )
        return listOf(
            loading,
            failedFallback,
            fullReport(),
            clean,
            restrictedZero,
            restrictedVisible,
            unknownIssues,
            unknownFallback,
            sharedOnly,
            lowPmOnly,
            findingsOnly,
            findingsLowPm,
            behaviorInconsistent,
            behaviorInputMethod,
            behaviorTiming,
            behaviorExperimental,
            behaviorIncomplete,
            readyReport(thanox = ThanoxIpcReport(ThanoxIpcState.MATCHED, "iface", "detail")),
            readyReport(),
            readyReport(thanox = ThanoxIpcReport(ThanoxIpcState.NOT_COLLECTED)),
            readyReport(thanox = ThanoxIpcReport(ThanoxIpcState.UNAVAILABLE)),
            readyReport(thanox = ThanoxIpcReport(ThanoxIpcState.INCONCLUSIVE)),
            readyReport(history = PackageChangeHistory(NOT_COLLECTED)),
            readyReport(history = PackageChangeHistory(PERMISSION_DENIED)),
            readyReport(history = PackageChangeHistory(UNAVAILABLE)),
            readyReport(history = PackageChangeHistory(INVALID_RESPONSE)),
            readyReport(history = PackageChangeHistory(AVAILABLE, matchedTargets = allCategories.take(2))),
        ) + runtimeCopyReports() + oplusReports() + PackageInstallerProbeState.entries.map { state ->
            readyReport().copy(packageInstallerProbe = PackageInstallerProbeReport(state))
        }
    }

    private fun oplusReports(): List<DangerousAppsReport> = listOf(
        readyReport(
            oplusDebugPackages = OplusDebugPackages(
                state = OplusSettingState.AVAILABLE,
                scope = OplusQueryScope.FULL,
            ),
        ),
        readyReport(
            oplusDebugPackages = OplusDebugPackages(
                state = OplusSettingState.AVAILABLE,
                matchedPackages = listOf("bin.mt.plus.canary"),
                scope = OplusQueryScope.FULL,
                comparedCount = 1,
            ),
        ),
        readyReport(
            oplusDebugPackages = OplusDebugPackages(
                state = OplusSettingState.AVAILABLE,
                scope = OplusQueryScope.FULL,
                comparedCount = 1,
                missingCount = 1,
                missingTargets = listOf("com.example.missing"),
            ),
        ),
        readyReport(
            oplusDebugPackages = OplusDebugPackages(
                state = OplusSettingState.AVAILABLE,
                scope = OplusQueryScope.FULL,
                comparedCount = 1,
                limits = setOf(OplusComparisonLimit.QUERY_LIMIT),
            ),
        ),
        readyReport(oplusDebugPackages = OplusDebugPackages(state = OplusSettingState.PERMISSION_DENIED)),
        readyReport(oplusDebugPackages = OplusDebugPackages(state = OplusSettingState.TOO_LARGE)),
    )

    private fun fullReport(): DangerousAppsReport {
        val kinds = DangerousDetectionMethodKind.entries
        val findings = allCategories.mapIndexed { index, app ->
            finding(app, listOf(method(kinds[index % kinds.size])))
        } + DangerousAppFinding(
            target("Extra", DangerousAppCategory.MISC, "pkg.extra"),
            listOf(method(ACCESSIBILITY_SERVICE), method(SCENE_BROADCAST)),
        )
        val hidden = finding(
            target("Hidden", DangerousAppCategory.APP_HIDE_TOOL, "pkg.hidden"),
            listOf(method(PACKAGE_MANAGER), method(THANOX_IPC, detail = "raw hook")),
        )
        val behavior = listOf(
            check(HmaCheckKind.BROADCAST_CROSS_USER, HmaCheckState.INCONSISTENT, packages = listOf("pkg.a", "pkg.b")),
            check(HmaCheckKind.BROADCAST_RESULT_COMPLETION, HmaCheckState.TIMING_ANOMALY),
            check(HmaCheckKind.BROADCAST_RESULT_TO, HmaCheckState.EXPERIMENTAL_ANOMALY),
            check(HmaCheckKind.PACKAGE_INFO_EXCEPTION, HmaCheckState.CONSISTENT),
            check(HmaCheckKind.APPLICATION_INFO_EXCEPTION, HmaCheckState.UNAVAILABLE),
            check(HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY, HmaCheckState.INCONCLUSIVE),
            check(HmaCheckKind.UID_TASK_VISIBILITY, HmaCheckState.UNSUPPORTED, uids = listOf(10001, 10002)),
            check(HmaCheckKind.SECCOMP_UID_FILTER, HmaCheckState.PERMISSION_LIMITED),
            check(HmaCheckKind.UID_PERMISSION_VISIBILITY, HmaCheckState.PARTIAL),
            check(HmaCheckKind.ABSENT_PACKAGE_CONTROL, HmaCheckState.CONSISTENT),
            check(HmaCheckKind.SERVICE_STACK, HmaCheckState.CONSISTENT),
        )
        return readyReport(
            targets = allCategories,
            findings = findings,
            hidden = listOf(hidden),
            probes = kinds,
            visibility = FULL,
            visibleCount = 20,
            sharedDenied = true,
            issues = listOf("issue-1", "issue-2"),
            behavior = behavior,
            history = PackageChangeHistory(AVAILABLE, allCategories.take(2), sequenceNumber = 42),
            thanox = ThanoxIpcReport(ThanoxIpcState.MATCHED, "vendor.thanox.IService\$Stub", "raw thanox detail"),
        )
    }
}
