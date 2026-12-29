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
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppCategory
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousAppsReport
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility.RESTRICTED
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsDetailRowCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey as Key

class DangerousAppsContextAndImpactCopyTest {

    private val mapper = DangerousAppsCardCopyMapper()
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val error = DetectorStatus.info(InfoKind.ERROR)

    @Test
    fun `loading and failed reports expose single pending or failed evidence rows`() {
        val loading = mapper.map(DangerousAppsReport.loading(listOf(target("Alpha"))))
        assertRow(loading.contextRows.single(), Key.CONTEXT_SCAN, message(Key.VALUE_PENDING), support)
        assertRow(loading.impactRows.single(), Key.IMPACT_LABEL, message(Key.IMPACT_VALUE_INCOMPLETE), support, message(Key.IMPACT_DETAIL))
        assertRow(loading.methodRows.single(), Key.METHOD_PACKAGE_BEHAVIOR_PROBES, message(Key.VALUE_PENDING), support)

        val failed = mapper.map(DangerousAppsReport.failed(listOf(target("Alpha")), "raw failure"))
        assertRow(failed.contextRows.single(), Key.CONTEXT_SCAN, message(Key.CONTEXT_FAILED), error, UiText.Literal("raw failure"))
        assertRow(failed.impactRows.single(), Key.IMPACT_LABEL, message(Key.IMPACT_VALUE_INCOMPLETE), error, message(Key.IMPACT_DETAIL))
        assertRow(failed.methodRows.single(), Key.METHOD_PACKAGE_BEHAVIOR_PROBES, message(Key.VALUE_UNAVAILABLE), error)
    }

    @Test
    fun `clean ready report emits baseline rows without optional shared or issue rows`() {
        val card = mapper.map(readyReport(behavior = consistent()))
        assertEquals(5, card.contextRows.size)
        val labels = listOf(
            Key.CONTEXT_INVENTORY,
            Key.CONTEXT_PACKAGE_MANAGER,
            Key.CONTEXT_VISIBLE_PACKAGES,
            Key.CONTEXT_CATEGORIES,
            Key.CONTEXT_PROBE_FAMILIES,
        )
        card.contextRows.forEachIndexed { index, row -> assertMessage(row.label, labels[index]) }
        assertPlural(card.contextRows[0].value, Key.CONTEXT_INVENTORY_PACKAGES, 0, count(0))
        assertEquals(DetectorStatus.allClear(), card.contextRows[0].status)
        assertMessage(card.contextRows[1].value, Key.VISIBILITY_FULL)
        assertEquals(DetectorStatus.allClear(), card.contextRows[1].status)
        assertMessage(card.contextRows[2].value, Key.VALUE_UNAVAILABLE)
        assertEquals(support, card.contextRows[2].status)
        assertMessage(card.contextRows[3].value, Key.VALUE_NONE)
        assertEquals(support, card.contextRows[3].status)
        assertMessage(card.contextRows[4].value, Key.VALUE_NOT_REPORTED)
        assertEquals(DetectorStatus.allClear(), card.contextRows[4].status)
        assertNull(card.contextRows[4].detail)
        assertRow(card.impactRows.single(), Key.IMPACT_LABEL, message(Key.IMPACT_VALUE_AVAILABLE_ONLY), DetectorStatus.allClear(), message(Key.IMPACT_DETAIL))
    }

    @Test
    fun `full report joins categories probes and keeps shared storage and issues detail raw`() {
        val categories = listOf(
            DangerousAppCategory.ROOT_TOOL,
            DangerousAppCategory.PRIVACY_BYPASS,
            DangerousAppCategory.APP_HIDE_TOOL,
            DangerousAppCategory.MISC,
        )
        val apps = categories.mapIndexed { index, category -> target("App$index", category, "pkg.$index") }
        val findings = apps.map { finding(it, DangerousDetectionMethodKind.PACKAGE_MANAGER) }
        val probes = DangerousDetectionMethodKind.entries
        val card = mapper.map(
            readyReport(
                targets = apps,
                findings = findings,
                probes = probes,
                visibleCount = 9,
                sharedDenied = true,
                issues = listOf("issue one", "issue two"),
            ),
        )
        assertEquals(7, card.contextRows.size)
        assertPlural(card.contextRows[0].value, Key.CONTEXT_INVENTORY_PACKAGES, 4, count(4))
        assertMessage(card.contextRows[2].value, Key.VALUE_COUNT, count(9))
        assertEquals(DetectorStatus.allClear(), card.contextRows[2].status)
        val categoryLabels = categories.map { message(it.copyKey()) }
        assertMessage(
            card.contextRows[3].value,
            Key.LIST_PLUS,
            TextArg.Nested(joined(categoryLabels.take(3))),
            count(1),
        )
        assertEquals(DetectorStatus.warning(), card.contextRows[3].status)
        val probeLabels = probes.map { message(it.copyKey()) }
        assertMessage(
            card.contextRows[4].value,
            Key.LIST_PLUS,
            TextArg.Nested(joined(probeLabels.take(4))),
            count(probes.size - 4),
        )
        assertEquals(joined(probeLabels), card.contextRows[4].detail)
        assertRow(
            card.contextRows[5],
            Key.CONTEXT_SHARED_STORAGE_BASELINE,
            message(Key.CONTEXT_SHARED_STORAGE_ACCESS_DENIED),
            DetectorStatus.warning(),
            message(Key.CONTEXT_SHARED_STORAGE_DETAIL),
        )
        assertRow(
            card.contextRows[6],
            Key.CONTEXT_SCAN_ISSUES,
            message(Key.VALUE_COUNT, count(2)),
            support,
            UiText.Literal("issue one\nissue two"),
        )
    }

    @Test
    fun `short category and probe lists join without overflow marker`() {
        val app = target("Alpha", DangerousAppCategory.ROOT_TOOL)
        val card = mapper.map(
            readyReport(
                findings = listOf(finding(app, DangerousDetectionMethodKind.PACKAGE_MANAGER)),
                probes = listOf(DangerousDetectionMethodKind.PACKAGE_MANAGER, DangerousDetectionMethodKind.CREATE_PACKAGE_CONTEXT_ZIP),
                visibility = RESTRICTED,
                visibleCount = 3,
            ),
        )
        assertMessage(card.contextRows[3].value, Key.CATEGORY_ROOT_TOOL)
        val labels = listOf(
            message(DangerousDetectionMethodKind.PACKAGE_MANAGER.copyKey()),
            message(DangerousDetectionMethodKind.CREATE_PACKAGE_CONTEXT_ZIP.copyKey()),
        )
        assertMessage(card.contextRows[4].value, Key.LIST_JOIN_TWO, TextArg.Nested(labels[0]), TextArg.Nested(labels[1]))
        assertEquals(joined(labels), card.contextRows[4].detail)
        assertEquals(error, card.contextRows[1].status)
        assertEquals(error, card.contextRows[2].status)
        assertMessage(card.contextRows[1].value, Key.VISIBILITY_RESTRICTED)
        assertMessage(card.impactRows.single().value, Key.IMPACT_VALUE_CATALOG_PRESENCE)
        assertEquals(DetectorStatus.warning(), card.impactRows.single().status)
    }

    @Test
    fun `impact row follows typed priority for concealment behavior findings and thanox`() {
        val app = target("Alpha", DangerousAppCategory.ROOT_TOOL)
        val finding = finding(app, DangerousDetectionMethodKind.PACKAGE_MANAGER)
        val cases = listOf(
            readyReport(hidden = listOf(finding), findings = listOf(finding)) to Key.IMPACT_VALUE_PACKAGE_VISIBILITY_MISMATCH,
            readyReport(findings = listOf(finding), behavior = listOf(check(HmaCheckKind.UID_TASK_VISIBILITY, HmaCheckState.INCONSISTENT))) to Key.IMPACT_VALUE_BEHAVIOR_EVIDENCE,
            readyReport(
                thanox = ThanoxIpcReport(ThanoxIpcState.MATCHED),
                behavior = listOf(check(HmaCheckKind.BROADCAST_RESULT_COMPLETION, HmaCheckState.TIMING_ANOMALY)),
            ) to Key.IMPACT_VALUE_BEHAVIOR_EVIDENCE,
            readyReport(findings = listOf(finding), behavior = listOf(check(HmaCheckKind.UID_PERMISSION_VISIBILITY, HmaCheckState.EXPERIMENTAL_ANOMALY))) to Key.IMPACT_VALUE_EXPERIMENTAL_UID,
            readyReport(findings = listOf(finding), thanox = ThanoxIpcReport(ThanoxIpcState.MATCHED)) to Key.IMPACT_VALUE_CATALOG_PRESENCE,
            readyReport(thanox = ThanoxIpcReport(ThanoxIpcState.MATCHED)) to Key.IMPACT_VALUE_RUNTIME_SERVICE_PRESENCE,
        )
        cases.forEach { (report, expected) ->
            val row = mapper.map(report).impactRows.single()
            assertMessage(row.value, expected)
            val status = if (expected == Key.IMPACT_VALUE_PACKAGE_VISIBILITY_MISMATCH) {
                DetectorStatus.danger()
            } else {
                DetectorStatus.warning()
            }
            assertEquals(status, row.status)
            assertMessage(row.detail!!, Key.IMPACT_DETAIL)
        }
    }

    @Test
    fun `impact row status follows report status for clean low inventory shared and restricted`() {
        val cases = listOf(
            readyReport() to DetectorStatus.allClear(),
            readyReport(lowPm = true, visibleCount = 3) to DetectorStatus.warning(),
            readyReport(sharedDenied = true) to DetectorStatus.warning(),
            readyReport(visibility = RESTRICTED) to error,
        )
        cases.forEach { (report, expected) ->
            val row = mapper.map(report).impactRows.single()
            assertMessage(row.value, Key.IMPACT_VALUE_AVAILABLE_ONLY)
            assertEquals(expected, row.status)
        }
    }

    private fun consistent() = HmaCheckKind.entries.map { check(it, HmaCheckState.CONSISTENT) }

    private fun joined(items: List<UiText>): UiText =
        items.reduce { acc, item -> message(Key.LIST_JOIN_TWO, TextArg.Nested(acc), TextArg.Nested(item)) }

    private fun assertRow(
        row: DangerousAppsDetailRowCopy,
        label: Key,
        value: UiText,
        status: DetectorStatus,
        detail: UiText? = null,
    ) {
        assertMessage(row.label, label)
        assertEquals(value, row.value)
        assertEquals(status, row.status)
        assertEquals(detail, row.detail)
    }
}
