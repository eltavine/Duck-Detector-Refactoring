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
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.CREATE_PACKAGE_CONTEXT_ZIP
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.PACKAGE_MANAGER
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.DIRECTORY_LISTING
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.THANOX_IPC
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsDetailRowCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey as Key

class DangerousAppsMethodRowsCopyTest {

    private val mapper = DangerousAppsCardCopyMapper()
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val error = DetectorStatus.info(InfoKind.ERROR)

    @Test
    fun `ready method rows map probe hits eligibility and preserve raw probe identifiers`() {
        val appOne = target("Alpha", DangerousAppCategory.ROOT_TOOL, "pkg.alpha")
        val appTwo = target("Beta", DangerousAppCategory.PRIVACY_BYPASS, "pkg.beta")
        val hiddenApp = target("Gamma", DangerousAppCategory.APP_HIDE_TOOL, "pkg.gamma")
        val card = mapper.map(
            readyReport(
                targets = listOf(appOne, appTwo, hiddenApp),
                findings = listOf(finding(appOne, PACKAGE_MANAGER), finding(appTwo, PACKAGE_MANAGER, CREATE_PACKAGE_CONTEXT_ZIP)),
                hidden = listOf(
                    finding(hiddenApp, methods = listOf(method(PACKAGE_MANAGER), method(CREATE_PACKAGE_CONTEXT_ZIP, hmaEligible = false))),
                ),
                probes = listOf(PACKAGE_MANAGER, CREATE_PACKAGE_CONTEXT_ZIP, DIRECTORY_LISTING, THANOX_IPC),
                thanox = ThanoxIpcReport(ThanoxIpcState.MATCHED, "vendor.thanox.IService\$Stub", "raw thanox detail"),
            ),
        )
        // The THANOX_IPC probe is reported exactly once through the dedicated IPC row.
        assertEquals(5, card.methodRows.size)
        assertProbe(card.methodRows[0], PACKAGE_MANAGER, 2, DetectorStatus.danger())
        assertProbe(card.methodRows[1], CREATE_PACKAGE_CONTEXT_ZIP, 1, DetectorStatus.warning())
        assertProbe(card.methodRows[2], DIRECTORY_LISTING, 0, support)
        val thanox = card.methodRows[3]
        assertMessage(thanox.label, Key.METHOD_THANOX_IPC)
        assertMessage(thanox.value, Key.THANOX_MATCHED)
        assertEquals(DetectorStatus.warning(), thanox.status)
        assertMessage(thanox.detail!!, Key.THANOX_DETAIL_MATCHED)
        assertMessage(
            thanox.detailAppendix[0],
            Key.THANOX_RETURNED_INTERFACE,
            TextArg.Literal("vendor.thanox.IService\$Stub"),
        )
        assertLiteral(thanox.detailAppendix[1], "raw thanox detail")
        val oplus = card.methodRows[4]
        assertMessage(oplus.label, Key.METHOD_OPLUS_DEBUG_PACKAGE)
        assertMessage(oplus.value, Key.OPLUS_NOT_COLLECTED)
        assertEquals(support, oplus.status)
        assertNull(oplus.detail)
    }

    @Test
    fun `thanox row maps every state to distinct value detail and status`() {
        data class Expected(val value: Key, val detail: Key, val status: DetectorStatus)
        val expected = mapOf(
            ThanoxIpcState.NOT_COLLECTED to Expected(Key.THANOX_NOT_COLLECTED, Key.THANOX_DETAIL_NOT_COLLECTED, support),
            ThanoxIpcState.NOT_OBSERVED to Expected(Key.THANOX_NOT_OBSERVED, Key.THANOX_DETAIL_NOT_OBSERVED, DetectorStatus.allClear()),
            ThanoxIpcState.MATCHED to Expected(Key.THANOX_MATCHED, Key.THANOX_DETAIL_MATCHED, DetectorStatus.warning()),
            ThanoxIpcState.UNAVAILABLE to Expected(Key.VALUE_UNAVAILABLE, Key.THANOX_DETAIL_UNAVAILABLE, error),
            ThanoxIpcState.INCONCLUSIVE to Expected(Key.THANOX_INCONCLUSIVE, Key.THANOX_DETAIL_INCONCLUSIVE, support),
        )
        assertEquals(ThanoxIpcState.entries.toSet(), expected.keys)
        expected.forEach { (state, copy) ->
            val report = readyReport(
                thanox = ThanoxIpcReport(
                    state = state,
                    observedDescriptor = if (state == ThanoxIpcState.MATCHED) "iface" else null,
                    detail = if (state == ThanoxIpcState.MATCHED) "raw detail" else null,
                ),
            )
            val rows = mapper.map(report).methodRows
            assertEquals(2, rows.size)
            assertMessage(rows[1].label, Key.METHOD_OPLUS_DEBUG_PACKAGE)
            val row = rows[0]
            assertMessage(row.label, Key.METHOD_THANOX_IPC)
            assertMessage(row.value, copy.value)
            assertEquals(copy.status, row.status)
            assertMessage(row.detail!!, copy.detail)
            if (state == ThanoxIpcState.MATCHED) {
                assertEquals(2, row.detailAppendix.size)
                assertMessage(row.detailAppendix[0], Key.THANOX_RETURNED_INTERFACE, TextArg.Literal("iface"))
                assertLiteral(row.detailAppendix[1], "raw detail")
            } else {
                assertTrue(row.detailAppendix.isEmpty())
            }
        }
    }

    @Test
    fun `behavior check rows map all kinds and states with status raw detail and typed appendix`() {
        val checks = HmaCheckKind.entries.mapIndexed { index, kind ->
            val state = HmaCheckState.entries[index % HmaCheckState.entries.size]
            check(
                kind = kind,
                state = state,
                detail = "raw detail $index",
                packages = if (index == 0) listOf("pkg.one", "pkg.two") else emptyList(),
                uids = if (index == 0) listOf(10001, 10002) else emptyList(),
            )
        }
        val allRows = mapper.map(readyReport(behavior = checks)).methodRows
        assertMessage(allRows[0].label, Key.METHOD_THANOX_IPC)
        assertMessage(allRows[1].label, Key.METHOD_OPLUS_DEBUG_PACKAGE)
        val rows = allRows.drop(2)
        assertEquals(checks.size, rows.size)
        checks.forEachIndexed { index, check ->
            val row = rows[index]
            assertMessage(row.label, check.kind.copyKey())
            assertMessage(row.value, check.state.copyKey())
            assertEquals(expectedStatus(check.state), row.status)
            assertLiteral(row.detail!!, "raw detail $index")
            if (index == 0) {
                assertEquals(2, row.detailAppendix.size)
                val packages = listOf(raw("pkg.one"), raw("pkg.two"))
                assertMessage(row.detailAppendix[0], Key.DETAIL_PACKAGES, TextArg.Nested(joined(packages)))
                val uids = listOf(raw("10001"), raw("10002"))
                assertMessage(row.detailAppendix[1], Key.DETAIL_UIDS, TextArg.Nested(joined(uids)))
            } else {
                assertTrue("Unexpected appendix for ${check.kind}", row.detailAppendix.isEmpty())
            }
        }
    }

    private fun assertProbe(row: DangerousAppsDetailRowCopy, kind: DangerousDetectionMethodKind, hits: Int, status: DetectorStatus) {
        assertMessage(row.label, kind.copyKey())
        assertPlural(row.value, Key.METHOD_HITS, hits, count(hits))
        assertEquals(status, row.status)
        assertMessage(row.detail!!, Key.METHOD_PROBE_DETAIL)
    }

    private fun expectedStatus(state: HmaCheckState): DetectorStatus = when (state) {
        HmaCheckState.CONSISTENT -> DetectorStatus.allClear()
        HmaCheckState.INCONSISTENT, HmaCheckState.TIMING_ANOMALY, HmaCheckState.EXPERIMENTAL_ANOMALY -> DetectorStatus.warning()
        HmaCheckState.UNAVAILABLE -> error
        HmaCheckState.UNSUPPORTED, HmaCheckState.INCONCLUSIVE, HmaCheckState.PERMISSION_LIMITED, HmaCheckState.PARTIAL -> support
    }

    private fun raw(value: String) = UiText.Literal(value)

    private fun joined(items: List<UiText>): UiText =
        items.reduce { acc, item -> message(Key.LIST_JOIN_TWO, TextArg.Nested(acc), TextArg.Nested(item)) }
}
