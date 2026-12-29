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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppFinding
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppTarget
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsIssue
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsStage
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethod
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorCheck
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaBehaviorDetail
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusDebugPackages
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistory
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsCardCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

internal fun target(
    appName: String,
    category: DangerousAppCategory = DangerousAppCategory.MISC,
    packageName: String = "pkg.$appName",
): DangerousAppTarget = DangerousAppTarget(packageName, appName, category)

internal fun method(
    kind: DangerousDetectionMethodKind,
    detail: String? = null,
    hmaEligible: Boolean = true,
): DangerousDetectionMethod = DangerousDetectionMethod(kind, detail, hmaEligible)

internal fun finding(target: DangerousAppTarget, vararg kinds: DangerousDetectionMethodKind): DangerousAppFinding =
    DangerousAppFinding(target, kinds.map(::method))

internal fun finding(target: DangerousAppTarget, methods: List<DangerousDetectionMethod>): DangerousAppFinding =
    DangerousAppFinding(target, methods)

internal fun check(
    kind: HmaCheckKind,
    state: HmaCheckState,
    detail: String = "check detail",
    packages: List<String> = emptyList(),
    uids: List<Int> = emptyList(),
    explanation: HmaBehaviorDetail? = null,
): HmaBehaviorCheck = HmaBehaviorCheck(
    kind = kind,
    state = state,
    detail = detail,
    packages = packages,
    uids = uids,
    explanation = explanation,
)

internal fun readyReport(
    targets: List<DangerousAppTarget> = emptyList(),
    findings: List<DangerousAppFinding> = emptyList(),
    hidden: List<DangerousAppFinding> = emptyList(),
    probes: List<DangerousDetectionMethodKind> = emptyList(),
    visibility: DangerousPackageVisibility = DangerousPackageVisibility.FULL,
    visibleCount: Int = 0,
    lowPm: Boolean = false,
    sharedDenied: Boolean = false,
    issues: List<String> = emptyList(),
    issueDetails: List<DangerousAppsIssue> = emptyList(),
    behavior: List<HmaBehaviorCheck> = emptyList(),
    history: PackageChangeHistory = PackageChangeHistory(PackageChangeHistoryState.AVAILABLE),
    thanox: ThanoxIpcReport = ThanoxIpcReport(ThanoxIpcState.NOT_OBSERVED),
    oplusDebugPackages: OplusDebugPackages = OplusDebugPackages(),
): DangerousAppsReport = DangerousAppsReport(
    stage = DangerousAppsStage.READY,
    packageVisibility = visibility,
    packageManagerVisibleCount = visibleCount,
    suspiciousLowPmInventory = lowPm,
    suspiciousSharedStorageDenied = sharedDenied,
    targets = targets,
    findings = findings,
    hiddenFromPackageManager = hidden,
    probesRan = probes,
    issues = issues,
    issueDetails = issueDetails,
    behaviorChecks = behavior,
    packageChangeHistory = history,
    thanoxIpc = thanox,
    oplusDebugPackages = oplusDebugPackages,
)

internal fun assertMessage(text: UiText, key: DangerousAppsCopyKey, vararg args: TextArg) {
    assertTrue("Expected Message($key) but was $text", text is UiText.Message)
    text as UiText.Message
    assertEquals(key, text.key)
    assertEquals(args.toList(), text.args)
}

internal fun assertPlural(text: UiText, key: DangerousAppsCopyKey, count: Int, vararg args: TextArg) {
    assertTrue("Expected Plural($key) but was $text", text is UiText.Plural)
    text as UiText.Plural
    assertEquals(key, text.key)
    assertEquals(count.toLong(), text.count)
    assertEquals(args.toList(), text.args)
}

internal fun assertLiteral(text: UiText, value: String) {
    assertTrue("Expected Literal but was $text", text is UiText.Literal)
    assertEquals(value, (text as UiText.Literal).value)
}

internal fun count(value: Int): TextArg.Count = TextArg.Count(value.toLong())

internal fun UiText.flattened(): List<UiText> = listOf(this) + when (this) {
    is UiText.Literal -> emptyList()
    is UiText.Message -> args.flatMap { it.flattened() }
    is UiText.Plural -> args.flatMap { it.flattened() }
}

private fun TextArg.flattened(): List<UiText> = when (this) {
    is TextArg.Literal -> emptyList()
    is TextArg.Count -> emptyList()
    is TextArg.Nested -> text.flattened()
}

internal fun DangerousAppsCardCopy.allTexts(): List<UiText> = buildList {
    addAll(listOf(title, subtitle, verdict, summary, noPackageHits, viewTargetsAction))
    addAll(sections.run { listOf(packages, history, impact, methods, scan) })
    headerFacts.forEach { addAll(listOf(it.label, it.value)) }
    hmaAlert?.let { alert ->
        addAll(listOf(alert.title, alert.summary))
        addAll(alert.hiddenPackages.flatMap { listOf(it.appName, it.packageName) + it.methods })
    }
    addAll(packageItems.flatMap { listOf(it.appName, it.packageName) + it.methods })
    addAll((contextRows + impactRows + methodRows).flatMap { row ->
        listOf(row.label, row.value) + listOfNotNull(row.detail) + row.detailAppendix
    })
    packageHistory?.let { history ->
        add(history.summary)
        addAll(history.packages.flatMap { listOf(it.appName, it.packageName, it.categoryLabel) })
    }
    addAll(
        listOf(
            targetsDialog.title,
            targetsDialog.summary,
            targetsDialog.closeLabel,
            targetsDialog.overviewLabel,
            targetsDialog.targetsMetricLabel,
            targetsDialog.categoriesMetricLabel,
            targetsDialog.targetsMetricValue,
            targetsDialog.categoriesMetricValue,
        ),
    )
    targetsDialog.groups.forEach { group ->
        add(group.label)
        addAll(group.targets.flatMap { listOf(it.appName, it.packageName, it.categoryLabel) })
    }
}

internal fun DangerousAppsCardCopy.allKeys(): List<DangerousAppsCopyKey> =
    allTexts().flatMap { it.flattened() }.mapNotNull { text ->
        when (text) {
            is UiText.Literal -> null
            is UiText.Message -> text.key as DangerousAppsCopyKey
            is UiText.Plural -> text.key as DangerousAppsCopyKey
        }
    }
