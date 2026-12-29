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
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory.PRIVACY_BYPASS
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory.APP_HIDE_TOOL
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory.ROOT_TOOL
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.CREATE_PACKAGE_CONTEXT_ZIP
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.PACKAGE_MANAGER
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistory
import com.eltavine.duckdetector.features.dangerousapps.domain.PackageChangeHistoryState
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey as Key

class DangerousAppsFindingsAndEnumCopyTest {

    private val mapper = DangerousAppsCardCopyMapper()

    @Test
    fun `enum copy tables are exhaustive and map every entry to its declared key`() {
        assertEquals(
            DangerousAppsHeaderFact.entries.associateWith { "FACT_${it.name}" },
            DangerousAppsHeaderFact.entries.associateWith { it.copyKey().name },
        )
        assertEquals(
            DangerousDetectionMethodKind.entries.map { "METHOD_KIND_${it.name}" }.toSet(),
            DangerousDetectionMethodKind.entries.map { it.copyKey().name }.toSet(),
        )
        val expectedKinds = HmaCheckKind.entries.associateWith { kind ->
            if (kind == HmaCheckKind.INPUT_METHOD_PACKAGE_VISIBILITY) {
                "METHOD_KIND_INPUT_METHOD_VISIBILITY"
            } else {
                "METHOD_KIND_${kind.name}"
            }
        }
        assertEquals(expectedKinds, HmaCheckKind.entries.associateWith { it.copyKey().name })
        assertEquals(
            HmaCheckState.entries.map { "HMA_STATE_${it.name}" }.toSet(),
            HmaCheckState.entries.map { it.copyKey().name }.toSet(),
        )
        assertEquals(
            DangerousAppCategory.entries.map { "CATEGORY_${it.name}" }.toSet(),
            DangerousAppCategory.entries.map { it.copyKey().name }.toSet(),
        )
        assertEquals(DangerousAppCategory.entries.size, DangerousAppCategory.entries.map { it.copyKey() }.toSet().size)
    }

    @Test
    fun `non-ready reports omit finding lists alert and package history`() {
        val apps = listOf(target("Alpha", ROOT_TOOL, "pkg.alpha"))
        listOf(DangerousAppsReport.loading(apps), DangerousAppsReport.failed(apps, "raw failure")).forEach { report ->
            val card = mapper.map(report)
            assertTrue(card.packageItems.isEmpty())
            assertNull(card.hmaAlert)
            assertNull(card.packageHistory)
            assertMessage(card.targetsDialog.groups.single().label, Key.CATEGORY_ROOT_TOOL)
            assertMessage(card.targetsDialog.targetsMetricValue, Key.VALUE_COUNT, count(1))
        }
    }

    @Test
    fun `ready findings sort by method count then name and preserve raw method details`() {
        val alpha = target("Alpha", PRIVACY_BYPASS, "pkg.Alpha")
        val beta = target("Beta", APP_HIDE_TOOL, "pkg.Beta")
        val zeta = target("zeta", ROOT_TOOL, "pkg.zeta")
        val report = readyReport(
            targets = listOf(zeta, alpha, beta),
            findings = listOf(
                finding(zeta, PACKAGE_MANAGER),
                finding(alpha, CREATE_PACKAGE_CONTEXT_ZIP),
                finding(beta, methods = listOf(method(CREATE_PACKAGE_CONTEXT_ZIP, detail = "raw appops"), method(PACKAGE_MANAGER))),
            ),
        )
        val items = mapper.map(report).packageItems
        assertEquals(listOf("Beta", "Alpha", "zeta"), items.map { (it.appName as com.eltavine.duckdetector.core.copy.UiText.Literal).value })
        assertLiteral(items[0].packageName, "pkg.Beta")
        assertLiteral(items[0].methods[0], "raw appops")
        assertMessage(items[0].methods[1], Key.METHOD_KIND_PACKAGE_MANAGER)
        assertLiteral(items[1].appName, "Alpha")
        assertLiteral(items[1].packageName, "pkg.Alpha")
        assertMessage(items[1].methods.single(), Key.METHOD_KIND_CREATE_PACKAGE_CONTEXT_ZIP)
        assertLiteral(items[2].appName, "zeta")
        assertLiteral(items[2].packageName, "pkg.zeta")
        assertMessage(items[2].methods.single(), Key.METHOD_KIND_PACKAGE_MANAGER)
    }

    @Test
    fun `hma alert keeps hidden finding order and maps identifiers and methods as typed copy`() {
        val alpha = target("Alpha", PRIVACY_BYPASS, "pkg.Alpha")
        val zeta = target("zeta", ROOT_TOOL, "pkg.zeta")
        val report = readyReport(
            targets = listOf(alpha, zeta),
            hidden = listOf(
                finding(zeta, PACKAGE_MANAGER),
                finding(alpha, methods = listOf(method(CREATE_PACKAGE_CONTEXT_ZIP, detail = "raw appops"), method(PACKAGE_MANAGER))),
            ),
        )
        val alert = mapper.map(report).hmaAlert!!
        assertMessage(alert.title, Key.HMA_ALERT_TITLE)
        assertMessage(alert.summary, Key.HMA_ALERT_SUMMARY)
        assertEquals(2, alert.hiddenPackages.size)
        assertLiteral(alert.hiddenPackages[0].appName, "zeta")
        assertLiteral(alert.hiddenPackages[0].packageName, "pkg.zeta")
        assertMessage(alert.hiddenPackages[0].methods.single(), Key.METHOD_KIND_PACKAGE_MANAGER)
        assertLiteral(alert.hiddenPackages[1].appName, "Alpha")
        assertLiteral(alert.hiddenPackages[1].packageName, "pkg.Alpha")
        assertLiteral(alert.hiddenPackages[1].methods[0], "raw appops")
        assertMessage(alert.hiddenPackages[1].methods[1], Key.METHOD_KIND_PACKAGE_MANAGER)
    }

    @Test
    fun `history summary maps every unavailable state without listing packages`() {
        val app = target("Alpha", ROOT_TOOL, "pkg.alpha")
        val expected = mapOf(
            PackageChangeHistoryState.NOT_COLLECTED to Key.HISTORY_NOT_COLLECTED,
            PackageChangeHistoryState.PERMISSION_DENIED to Key.HISTORY_PERMISSION_DENIED,
            PackageChangeHistoryState.UNAVAILABLE to Key.HISTORY_UNAVAILABLE,
            PackageChangeHistoryState.INVALID_RESPONSE to Key.HISTORY_INVALID_RESPONSE,
        )
        expected.forEach { (state, key) ->
            val report = readyReport(history = PackageChangeHistory(state, matchedTargets = listOf(app), sequenceNumber = 7))
            val history = mapper.map(report).packageHistory!!
            assertMessage(history.summary, key)
            assertTrue(history.packages.isEmpty())
        }
    }

    @Test
    fun `available history summarizes sequence or absence and maps matched target apps`() {
        val app = target("Alpha", ROOT_TOOL, "pkg.alpha")
        val other = target("Beta", PRIVACY_BYPASS, "pkg.beta")
        val withoutSequence = mapper.map(
            readyReport(history = PackageChangeHistory(PackageChangeHistoryState.AVAILABLE, matchedTargets = listOf(app, other))),
        ).packageHistory!!
        assertPlural(withoutSequence.summary, Key.HISTORY_AVAILABLE_NO_SEQUENCE, 2, count(2))
        assertEquals(2, withoutSequence.packages.size)
        assertLiteral(withoutSequence.packages[0].appName, "Alpha")
        assertLiteral(withoutSequence.packages[0].packageName, "pkg.alpha")
        assertEquals(ROOT_TOOL, withoutSequence.packages[0].category)
        assertMessage(withoutSequence.packages[0].categoryLabel, Key.CATEGORY_ROOT_TOOL)
        assertLiteral(withoutSequence.packages[1].appName, "Beta")
        assertMessage(withoutSequence.packages[1].categoryLabel, Key.CATEGORY_PRIVACY_BYPASS)

        val withSequence = mapper.map(
            readyReport(history = PackageChangeHistory(PackageChangeHistoryState.AVAILABLE, sequenceNumber = 42)),
        ).packageHistory!!
        assertPlural(
            withSequence.summary,
            Key.HISTORY_AVAILABLE_SEQUENCE,
            0,
            count(0),
            TextArg.Literal("42"),
        )
        assertTrue(withSequence.packages.isEmpty())
    }

    @Test
    fun `targets dialog groups targets in encounter order with typed category labels`() {
        val rootOne = target("Root One", ROOT_TOOL, "pkg.root.one")
        val accessibilityApp = target("Access", PRIVACY_BYPASS, "pkg.access")
        val rootTwo = target("Root Two", ROOT_TOOL, "pkg.root.two")
        val dialog = mapper.map(readyReport(targets = listOf(rootOne, accessibilityApp, rootTwo))).targetsDialog
        assertMessage(dialog.title, Key.DIALOG_TITLE)
        assertMessage(dialog.summary, Key.DIALOG_SUMMARY)
        assertMessage(dialog.closeLabel, Key.DIALOG_CLOSE)
        assertMessage(dialog.overviewLabel, Key.DIALOG_OVERVIEW)
        assertMessage(dialog.targetsMetricLabel, Key.FACT_TARGETS)
        assertMessage(dialog.categoriesMetricLabel, Key.FACT_CATEGORIES)
        assertMessage(dialog.targetsMetricValue, Key.VALUE_COUNT, count(3))
        assertMessage(dialog.categoriesMetricValue, Key.VALUE_COUNT, count(2))
        assertEquals(listOf(ROOT_TOOL, PRIVACY_BYPASS), dialog.groups.map { it.category })
        assertMessage(dialog.groups[0].label, Key.CATEGORY_ROOT_TOOL)
        assertMessage(dialog.groups[1].label, Key.CATEGORY_PRIVACY_BYPASS)
        assertEquals(listOf("Root One", "Root Two"), dialog.groups[0].targets.map { (it.appName as com.eltavine.duckdetector.core.copy.UiText.Literal).value })
        assertLiteral(dialog.groups[0].targets[0].packageName, "pkg.root.one")
        assertMessage(dialog.groups[0].targets[0].categoryLabel, Key.CATEGORY_ROOT_TOOL)
        assertLiteral(dialog.groups[1].targets.single().appName, "Access")
        assertLiteral(dialog.groups[1].targets.single().packageName, "pkg.access")
        assertEquals(PRIVACY_BYPASS, dialog.groups[1].targets.single().category)
        assertMessage(dialog.groups[1].targets.single().categoryLabel, Key.CATEGORY_PRIVACY_BYPASS)
    }
}
