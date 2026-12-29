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
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility.FULL
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility.RESTRICTED
import com.eltavine.duckdetector.features.dangerousapps.domain.DangerousPackageVisibility.UNKNOWN
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckKind
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCheckState
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcReport
import com.eltavine.duckdetector.features.dangerousapps.domain.ThanoxIpcState
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFact
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHeaderFactCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey as Key

class DangerousAppsCardCopyMapperTest {

    private val mapper = DangerousAppsCardCopyMapper()
    private val consistent = HmaCheckKind.entries.map { check(it, HmaCheckState.CONSISTENT) }
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val error = DetectorStatus.info(InfoKind.ERROR)

    @Test
    fun `loading report exposes scanning copy and pending header facts`() {
        val apps = listOf(target("Alpha"), target("Beta", DangerousAppCategory.ROOT_TOOL))
        val card = mapper.map(DangerousAppsReport.loading(apps))
        assertMessage(card.title, Key.TITLE)
        assertPlural(card.subtitle, Key.SUBTITLE_TARGETS, 2, count(2))
        assertMessage(card.verdict, Key.VERDICT_SCANNING)
        assertMessage(card.summary, Key.SUMMARY_LOADING)
        assertMessage(card.noPackageHits, Key.NO_PACKAGE_HITS)
        assertMessage(card.viewTargetsAction, Key.ACTION_VIEW_TARGETS, count(2))
        assertEquals(
            listOf(Key.SECTION_PACKAGES, Key.SECTION_HISTORY, Key.SECTION_IMPACT, Key.SECTION_METHODS, Key.SECTION_SCAN),
            listOf(
                card.sections.packages,
                card.sections.history,
                card.sections.impact,
                card.sections.methods,
                card.sections.scan,
            ).map { (it as UiText.Message).key },
        )
        assertHeaderFacts(
            card.headerFacts,
            listOf(
                Triple(Key.FACT_RUNTIME, message(Key.VALUE_PENDING), support),
                Triple(Key.FACT_PM, message(Key.VALUE_PENDING), support),
                Triple(Key.FACT_HITS, message(Key.VALUE_PENDING), support),
                Triple(Key.FACT_HIDDEN, message(Key.VALUE_PENDING), support),
            ),
        )
        assertTrue(card.packageItems.isEmpty())
        assertTrue(card.contextRows.size == 1 && card.impactRows.size == 1 && card.methodRows.size == 1)
    }

    @Test
    fun `failed report keeps raw failure issue and unavailable facts`() {
        val card = mapper.map(DangerousAppsReport.failed(listOf(target("Alpha")), "raw scan failure"))
        assertMessage(card.verdict, Key.VERDICT_INVENTORY_FAILED)
        assertLiteral(card.summary, "raw scan failure")
        assertHeaderFacts(
            card.headerFacts,
            listOf(Key.FACT_RUNTIME, Key.FACT_PM, Key.FACT_HITS, Key.FACT_HIDDEN).map {
                Triple(it, message(Key.VALUE_UNAVAILABLE), error)
            },
        )
        assertEquals(error, card.headerFacts.first().status)
    }

    @Test
    fun `full subtitles keep target plural as nested count argument`() {
        val base = plural(Key.SUBTITLE_TARGETS, 2, count(2))
        assertMessage(
            mapper.map(readyReport(targets = twoApps(), visibility = FULL)).subtitle,
            Key.SUBTITLE_FULL,
            TextArg.Nested(base),
        )
        assertMessage(
            mapper.map(readyReport(targets = twoApps(), visibility = FULL, visibleCount = 3)).subtitle,
            Key.SUBTITLE_FULL_VISIBLE,
            TextArg.Nested(base),
            count(3),
        )
        assertMessage(
            mapper.map(readyReport(visibility = FULL, visibleCount = 5)).subtitle,
            Key.SUBTITLE_FULL_VISIBLE,
            TextArg.Nested(plural(Key.SUBTITLE_TARGETS, 0, count(0))),
            count(5),
        )
    }

    @Test
    fun `restricted and unknown subtitles distinguish visible count availability`() {
        val base = plural(Key.SUBTITLE_TARGETS, 2, count(2))
        assertMessage(
            mapper.map(readyReport(targets = twoApps(), visibility = RESTRICTED)).subtitle,
            Key.SUBTITLE_SCOPED,
            TextArg.Nested(base),
        )
        assertMessage(
            mapper.map(readyReport(targets = twoApps(), visibility = RESTRICTED, visibleCount = 3)).subtitle,
            Key.SUBTITLE_SCOPED_VISIBLE,
            TextArg.Nested(base),
            count(3),
        )
        assertPlural(mapper.map(readyReport(targets = twoApps(), visibility = UNKNOWN, visibleCount = 3)).subtitle, Key.SUBTITLE_TARGETS, 2, count(2))
    }

    @Test
    fun `full visibility header covers clear pending and low package manager inventory`() {
        val clean = mapper.map(readyReport(targets = twoApps(), behavior = consistent))
        assertHeaderFacts(
            clean.headerFacts,
            listOf(
                Triple(Key.FACT_RUNTIME, plural(Key.HEADER_RUNTIME_SIGNALS, 0, count(0)), DetectorStatus.allClear()),
                Triple(Key.FACT_PM, message(Key.HEADER_PM_FULL), DetectorStatus.allClear()),
                Triple(Key.FACT_HITS, message(Key.VALUE_COUNT, count(0)), DetectorStatus.allClear()),
                Triple(Key.FACT_HIDDEN, message(Key.VALUE_COUNT, count(0)), DetectorStatus.allClear()),
            ),
        )
        val lowPm = mapper.map(readyReport(behavior = consistent, lowPm = true, visibleCount = 5))
        assertMessage(
            lowPm.headerFacts[1].value,
            Key.HEADER_PM_WITH_COUNT,
            TextArg.Nested(message(Key.HEADER_PM_FULL)),
            count(5),
        )
        assertEquals(DetectorStatus.warning(), lowPm.headerFacts[1].status)
        assertTrue(lowPm.headerFacts[0].value is UiText.Plural)
    }

    @Test
    fun `restricted unknown and hit header facts carry typed values and statuses`() {
        val restricted = mapper.map(readyReport(visibility = RESTRICTED, lowPm = true, visibleCount = 2, behavior = consistent))
        assertMessage(
            restricted.headerFacts[1].value,
            Key.HEADER_PM_WITH_COUNT,
            TextArg.Nested(message(Key.HEADER_PM_SCOPED)),
            count(2),
        )
        assertEquals(error, restricted.headerFacts[1].status)

        val unknown = mapper.map(readyReport(visibility = UNKNOWN, visibleCount = 3, behavior = consistent))
        assertMessage(
            unknown.headerFacts[1].value,
            Key.HEADER_PM_WITH_COUNT,
            TextArg.Nested(message(Key.VALUE_PENDING)),
            count(3),
        )
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), unknown.headerFacts[1].status)

        val hiddenFinding = finding(target("RootLock", DangerousAppCategory.ROOT_TOOL), com.eltavine.duckdetector.features.dangerousapps.domain.DangerousDetectionMethodKind.PACKAGE_MANAGER)
        val hits = mapper.map(
            readyReport(
                targets = twoApps(),
                findings = listOf(hiddenFinding),
                hidden = listOf(hiddenFinding),
            ),
        )
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), hits.headerFacts[0].status)
        assertMessage(hits.headerFacts[0].value, Key.VALUE_INCOMPLETE)
        assertMessage(hits.headerFacts[2].value, Key.VALUE_COUNT, count(1))
        assertEquals(DetectorStatus.warning(), hits.headerFacts[2].status)
        assertMessage(hits.headerFacts[3].value, Key.VALUE_COUNT, count(1))
        assertEquals(DetectorStatus.danger(), hits.headerFacts[3].status)
        assertMessage(hits.verdict, Key.VERDICT_CONCEALMENT)
        assertPlural(hits.summary, Key.SUMMARY_HIDDEN, 1, count(1))
    }

    private fun assertHeaderFacts(
        actual: List<DangerousAppsHeaderFactCopy>,
        expected: List<Triple<Key, UiText, DetectorStatus>>,
    ) {
        assertEquals(listOf(DangerousAppsHeaderFact.RUNTIME, DangerousAppsHeaderFact.PM, DangerousAppsHeaderFact.HITS, DangerousAppsHeaderFact.HIDDEN), actual.map { it.fact })
        expected.forEachIndexed { index, (label, value, status) ->
            assertMessage(actual[index].label, label)
            assertEquals(value, actual[index].value)
            assertEquals(status, actual[index].status)
        }
    }

    private fun twoApps() = listOf(
        target("Alpha", DangerousAppCategory.ROOT_TOOL, "pkg.alpha"),
        target("Beta", DangerousAppCategory.APP_HIDE_TOOL, "pkg.beta"),
    )
}
