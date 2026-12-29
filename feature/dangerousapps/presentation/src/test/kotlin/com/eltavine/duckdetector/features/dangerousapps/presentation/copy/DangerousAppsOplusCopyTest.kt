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
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusComparisonLimit
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusDebugPackages
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusQueryScope
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusSettingState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey as Key

class DangerousAppsOplusCopyTest {

    private val mapper = DangerousAppsCardCopyMapper()
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val warning = DetectorStatus.warning()

    @Test
    fun `verdict and summary map Oplus review mismatch and incomplete branches`() {
        val matched = OplusDebugPackages(
            state = OplusSettingState.AVAILABLE,
            matchedPackages = listOf("pkg.matched"),
            scope = OplusQueryScope.FULL,
            comparedCount = 1,
        )
        val mismatch = OplusDebugPackages(
            state = OplusSettingState.AVAILABLE,
            scope = OplusQueryScope.FULL,
            comparedCount = 1,
            missingCount = 1,
            missingTargets = listOf("pkg.missing"),
        )
        val incompleteLimit = OplusDebugPackages(
            state = OplusSettingState.AVAILABLE,
            scope = OplusQueryScope.FULL,
            comparedCount = 1,
            limits = setOf(OplusComparisonLimit.QUERY_LIMIT),
        )
        val incompleteScope = OplusDebugPackages(
            state = OplusSettingState.AVAILABLE,
            scope = OplusQueryScope.DECLARED,
        )
        val permissionDenied = OplusDebugPackages(state = OplusSettingState.PERMISSION_DENIED)

        assertMessage(card(matched).verdict, Key.OPLUS_MATCH)
        assertMessage(card(matched).summary, Key.OPLUS_RECORD_DETAIL)
        assertMessage(card(mismatch).verdict, Key.IMPACT_VALUE_PACKAGE_VISIBILITY_MISMATCH)
        assertMessage(card(mismatch).summary, Key.OPLUS_DIFFERENCE_DETAIL)
        listOf(incompleteLimit, incompleteScope, permissionDenied).forEach { oplus ->
            assertMessage(card(oplus).verdict, Key.OPLUS_INCOMPLETE_VERDICT)
            assertMessage(card(oplus).summary, Key.OPLUS_INCOMPLETE_DETAIL)
        }
        listOf(
            OplusDebugPackages(state = OplusSettingState.NOT_COLLECTED),
            OplusDebugPackages(state = OplusSettingState.UNSUPPORTED),
        ).forEach { oplus ->
            assertMessage(card(oplus).verdict, Key.VERDICT_NO_RISKY)
            assertMessage(card(oplus).summary, Key.SUMMARY_NO_HITS)
        }
    }

    @Test
    fun `profile ambiguity suppresses visibility mismatch while retained matches still review`() {
        val ambiguousMatched = OplusDebugPackages(
            state = OplusSettingState.AVAILABLE,
            matchedPackages = listOf("pkg.matched"),
            scope = OplusQueryScope.FULL,
            comparedCount = 1,
            missingCount = 1,
            missingTargets = listOf("pkg.missing"),
            limits = setOf(OplusComparisonLimit.PROFILE_AMBIGUOUS),
        )
        val rows = card(ambiguousMatched).methodRows
        assertMessage(card(ambiguousMatched).verdict, Key.OPLUS_MATCH)
        assertMessage(card(ambiguousMatched).summary, Key.OPLUS_RECORD_DETAIL)
        assertMessage(rows[1].value, Key.OPLUS_MATCH)
        assertEquals(warning, rows[1].status)
        assertMessage(rows[2].value, Key.HMA_STATE_INCONCLUSIVE)
        assertEquals(support, rows[2].status)

        val ambiguousUnmatched = ambiguousMatched.copy(matchedPackages = emptyList())
        assertMessage(card(ambiguousUnmatched).verdict, Key.OPLUS_INCOMPLETE_VERDICT)
        assertMessage(card(ambiguousUnmatched).summary, Key.OPLUS_INCOMPLETE_DETAIL)
        assertMessage(card(ambiguousUnmatched).methodRows[1].value, Key.OPLUS_OBSERVED)
    }

    @Test
    fun `records row maps every setting state to typed value detail and status`() {
        data class Expected(val value: Key, val detail: UiText?, val status: DetectorStatus)
        val expected = mapOf(
            OplusSettingState.NOT_COLLECTED to Expected(Key.OPLUS_NOT_COLLECTED, null, support),
            OplusSettingState.UNSUPPORTED to Expected(Key.HMA_STATE_UNSUPPORTED, null, support),
            OplusSettingState.EMPTY to Expected(Key.OPLUS_NOT_EVALUATED, null, support),
            OplusSettingState.PERMISSION_DENIED to Expected(Key.OPLUS_ACCESS_DENIED, null, support),
            OplusSettingState.UNAVAILABLE to Expected(Key.VALUE_UNAVAILABLE, null, support),
            OplusSettingState.INVALID to Expected(Key.HMA_STATE_INCONCLUSIVE, null, support),
            OplusSettingState.UNSTABLE to Expected(Key.HMA_STATE_INCONCLUSIVE, raw(""), support),
            OplusSettingState.TOO_LARGE to Expected(Key.OPLUS_SIZE_LIMIT_EXCEEDED, null, support),
            OplusSettingState.AVAILABLE to Expected(Key.OPLUS_OBSERVED, message(Key.OPLUS_RECORD_DETAIL), support),
        )
        assertEquals(OplusSettingState.entries.toSet(), expected.keys)
        expected.forEach { (state, copy) ->
            val rows = card(OplusDebugPackages(state = state)).methodRows
            assertEquals(if (state == OplusSettingState.AVAILABLE) 3 else 2, rows.size)
            assertMessage(rows[0].label, Key.METHOD_THANOX_IPC)
            val row = rows[1]
            assertMessage(row.label, Key.METHOD_OPLUS_DEBUG_PACKAGE)
            assertMessage(row.value, copy.value)
            assertEquals(copy.status, row.status)
            assertEquals(copy.detail, row.detail)
            assertTrue(row.detailAppendix.isEmpty())
            if (state == OplusSettingState.AVAILABLE) {
                assertMessage(rows[2].label, Key.METHOD_OPLUS_PACKAGE_MANAGER)
            }
        }
    }

    @Test
    fun `unstable records row joins limit names with localized list structure`() {
        val report = OplusDebugPackages(
            state = OplusSettingState.UNSTABLE,
            limits = linkedSetOf(OplusComparisonLimit.MALFORMED_ENTRY, OplusComparisonLimit.SETTING_CHANGED),
        )
        val row = card(report).methodRows[1]
        assertMessage(row.value, Key.HMA_STATE_INCONCLUSIVE)
        assertEquals(
            message(
                Key.LIST_JOIN_TWO,
                nested(raw("MALFORMED_ENTRY")),
                nested(raw("SETTING_CHANGED")),
            ),
            row.detail,
        )
    }

    @Test
    fun `available Oplus rows map matched records comparison counts and visibility`() {
        val matched = OplusDebugPackages(
            state = OplusSettingState.AVAILABLE,
            matchedPackages = listOf("pkg.one", "pkg.two"),
            scope = OplusQueryScope.FULL,
            comparedCount = 2,
        )
        val rows = card(matched).methodRows
        assertEquals(3, rows.size)
        val records = rows[1]
        assertMessage(records.label, Key.METHOD_OPLUS_DEBUG_PACKAGE)
        assertMessage(records.value, Key.OPLUS_MATCH)
        assertEquals(warning, records.status)
        assertEquals(
            lines(
                message(Key.OPLUS_RECORD_DETAIL),
                namedList("pkg.one", "pkg.two"),
            ),
            records.detail,
        )
        val visibility = rows[2]
        assertMessage(visibility.label, Key.METHOD_OPLUS_PACKAGE_MANAGER)
        assertMessage(visibility.value, Key.HMA_STATE_CONSISTENT)
        assertEquals(support, visibility.status)
        assertEquals(comparison("getInstalledPackages + getPackageInfo", compared = 2, unresolved = 0), visibility.detail)
        assertTrue(records.detailAppendix.isEmpty() && visibility.detailAppendix.isEmpty())
    }

    @Test
    fun `available comparison row maps mismatch against targets caveat and limits`() {
        val report = OplusDebugPackages(
            state = OplusSettingState.AVAILABLE,
            scope = OplusQueryScope.FULL,
            comparedCount = 2,
            missingCount = 2,
            missingTargets = listOf("pkg.a", "pkg.b"),
            limits = linkedSetOf(OplusComparisonLimit.QUERY_LIMIT, OplusComparisonLimit.SETTING_CHANGED),
        )
        val rows = card(report).methodRows
        assertMessage(rows[1].value, Key.OPLUS_OBSERVED)
        assertMessage(rows[1].detail!!, Key.OPLUS_RECORD_DETAIL)
        assertEquals(support, rows[1].status)
        val visibility = rows[2]
        assertMessage(visibility.value, Key.IMPACT_VALUE_PACKAGE_VISIBILITY_MISMATCH)
        assertEquals(warning, visibility.status)
        assertEquals(
            lines(
                comparison("getInstalledPackages + getPackageInfo", compared = 2, unresolved = 2),
                namedList("pkg.a", "pkg.b"),
                message(Key.OPLUS_DIFFERENCE_DETAIL),
                namedList("QUERY_LIMIT", "SETTING_CHANGED"),
            ),
            visibility.detail,
        )
    }

    @Test
    fun `available comparison row maps ambiguity partial limits and not evaluated scope`() {
        val ambiguous = OplusDebugPackages(
            state = OplusSettingState.AVAILABLE,
            scope = OplusQueryScope.FULL,
            comparedCount = 1,
            missingCount = 1,
            missingTargets = listOf("pkg.missing"),
            limits = setOf(OplusComparisonLimit.PROFILE_AMBIGUOUS),
        )
        assertMessage(card(ambiguous).methodRows[2].value, Key.HMA_STATE_INCONCLUSIVE)
        assertEquals(support, card(ambiguous).methodRows[2].status)
        assertEquals(
            lines(
                comparison("getInstalledPackages + getPackageInfo", compared = 1, unresolved = 1),
                raw("pkg.missing"),
                message(Key.OPLUS_DIFFERENCE_DETAIL),
                raw("PROFILE_AMBIGUOUS"),
            ),
            card(ambiguous).methodRows[2].detail,
        )

        val limited = OplusDebugPackages(
            state = OplusSettingState.AVAILABLE,
            scope = OplusQueryScope.FULL,
            limits = linkedSetOf(OplusComparisonLimit.QUERY_LIMIT, OplusComparisonLimit.SETTING_CHANGED),
        )
        assertEquals(support, card(limited).methodRows[2].status)
        assertMessage(card(limited).methodRows[2].value, Key.HMA_STATE_PARTIAL)
        assertEquals(
            lines(
                comparison("getInstalledPackages + getPackageInfo", compared = 0, unresolved = 0),
                namedList("QUERY_LIMIT", "SETTING_CHANGED"),
            ),
            card(limited).methodRows[2].detail,
        )

        val notEvaluated = OplusDebugPackages(
            state = OplusSettingState.AVAILABLE,
            scope = OplusQueryScope.NONE,
        )
        assertMessage(card(notEvaluated).methodRows[2].value, Key.OPLUS_NOT_EVALUATED)
        assertEquals(support, card(notEvaluated).methodRows[2].status)
        assertEquals(
            comparison("<queries> + getPackageInfo", compared = 0, unresolved = 0),
            card(notEvaluated).methodRows[2].detail,
        )
        assertMessage(card(notEvaluated).verdict, Key.OPLUS_INCOMPLETE_VERDICT)
    }

    private fun card(oplus: OplusDebugPackages) = mapper.map(readyReport(oplusDebugPackages = oplus))

    private fun comparison(scope: String, compared: Int, unresolved: Int): UiText = message(
        Key.OPLUS_COMPARISON_COUNTS,
        rawArg(scope),
        count(compared),
        count(unresolved),
    )

    private fun namedList(vararg names: String): UiText =
        names.map(::raw).reduce { accumulated, item ->
            message(Key.LIST_JOIN_TWO, nested(accumulated), nested(item))
        }

    private fun lines(vararg parts: UiText): UiText =
        parts.reduce { accumulated, part ->
            message(Key.LIST_JOIN_LINES, nested(accumulated), nested(part))
        }
}
