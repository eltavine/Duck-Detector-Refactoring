/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.dashboard.presentation.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.features.dashboard.presentation.model.DashboardOverviewModel
import com.eltavine.duckdetector.features.dashboard.presentation.model.OverviewVerdict
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardOverview
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DashboardFocusCopyTest {

    @Test
    fun `overview publishes typed titles for prioritized multiple focus without changing canonical export`() {
        val overview = buildDashboardOverview(
            listOf(
                contribution("info", "Gamma", DetectorStatus.info(InfoKind.SUPPORT), TypedTitleKey.GAMMA),
                contribution("warning", "Bravo", DetectorStatus.warning(), TypedTitleKey.BRAVO),
                contribution("danger", "Alpha", DetectorStatus.danger(), TypedTitleKey.ALPHA),
            ),
        )

        assertEquals(OverviewVerdict.DANGER, overview.verdict)
        assertEquals("Danger", overview.headline)
        assertEquals("Start with Alpha and Bravo.", overview.summary)
        assertEquals(listOf("Alpha", "Bravo"), overview.focusTitles)
        assertEquals(
            listOf(UiText.Message(TypedTitleKey.ALPHA), UiText.Message(TypedTitleKey.BRAVO)),
            overview.focusTitleCopies,
        )
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_DANGER,
                listOf(
                    TextArg.Nested(
                        UiText.Message(
                            DashboardCopyKey.FOCUS_PAIR,
                            listOf(
                                TextArg.Nested(UiText.Message(TypedTitleKey.ALPHA)),
                                TextArg.Nested(UiText.Message(TypedTitleKey.BRAVO)),
                            ),
                        ),
                    ),
                ),
            ),
            overview.copy.summary,
        )
    }

    @Test
    fun `single danger warning and info focus use the typed title directly in each summary`() {
        val danger = buildDashboardOverview(
            listOf(contribution("danger", "Alpha", DetectorStatus.danger(), TypedTitleKey.ALPHA)),
        )
        assertEquals(OverviewVerdict.DANGER, danger.verdict)
        assertEquals("Danger", danger.headline)
        assertEquals("Start with Alpha.", danger.summary)
        assertEquals(listOf("Alpha"), danger.focusTitles)
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_DANGER,
                listOf(TextArg.Nested(UiText.Message(TypedTitleKey.ALPHA))),
            ),
            danger.copy.summary,
        )

        val warning = buildDashboardOverview(
            listOf(contribution("warning", "Bravo", DetectorStatus.warning(), TypedTitleKey.BRAVO)),
        )
        assertEquals(OverviewVerdict.WARNING, warning.verdict)
        assertEquals("Warning", warning.headline)
        assertEquals("Review Bravo next.", warning.summary)
        assertEquals(listOf("Bravo"), warning.focusTitles)
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_WARNING,
                listOf(TextArg.Nested(UiText.Message(TypedTitleKey.BRAVO))),
            ),
            warning.copy.summary,
        )

        val info = buildDashboardOverview(
            listOf(contribution("info", "Gamma", DetectorStatus.info(InfoKind.ERROR), TypedTitleKey.GAMMA)),
        )
        assertEquals(OverviewVerdict.INFO, info.verdict)
        assertEquals("Info", info.headline)
        assertEquals(
            "Gamma need more context before treating results as clean.",
            info.summary,
        )
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_INFO,
                listOf(TextArg.Nested(UiText.Message(TypedTitleKey.GAMMA))),
            ),
            info.copy.summary,
        )
    }

    @Test
    fun `mixed typed and unknown titles keep typed nesting and literal fallback per contribution`() {
        val overview = buildDashboardOverview(
            listOf(
                contribution("typed", "Alpha", DetectorStatus.danger(), TypedTitleKey.ALPHA),
                contribution("legacy", "Bravo", DetectorStatus.danger(), typedKey = null),
            ),
        )

        assertEquals("Danger", overview.headline)
        assertEquals("Start with Alpha and Bravo.", overview.summary)
        assertEquals(listOf("Alpha", "Bravo"), overview.focusTitles)
        assertEquals(
            listOf(UiText.Message(TypedTitleKey.ALPHA), UiText.Literal("Bravo")),
            overview.focusTitleCopies,
        )
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_DANGER,
                listOf(
                    TextArg.Nested(
                        UiText.Message(
                            DashboardCopyKey.FOCUS_PAIR,
                            listOf(
                                TextArg.Nested(UiText.Message(TypedTitleKey.ALPHA)),
                                TextArg.Nested(UiText.Literal("Bravo")),
                            ),
                        ),
                    ),
                ),
            ),
            overview.copy.summary,
        )
    }

    @Test
    fun `empty contributions produce a ready overview with no focus copy`() {
        val overview = buildDashboardOverview(emptyList())

        assertEquals(OverviewVerdict.READY, overview.verdict)
        assertEquals("Detector cards will populate as local checks complete.", overview.summary)
        assertTrue(overview.focusTitles.isEmpty())
        assertTrue(overview.focusTitleCopies.isEmpty())
        assertEquals(UiText.Message(DashboardCopyKey.SUMMARY_READY), overview.copy.summary)
    }

    @Test
    fun `direct model construction keeps canonical focus titles as explicit literal fallback`() {
        val overview = DashboardOverviewModel(
            title = "Security overview",
            headline = "Danger",
            summary = "Start with Legacy and Secondary.",
            status = DetectorStatus.danger(),
            metrics = emptyList(),
            verdict = OverviewVerdict.DANGER,
            focusTitles = listOf("Legacy", "Secondary"),
            titleDescribesCompletedScan = false,
        )

        assertEquals(listOf(UiText.Literal("Legacy"), UiText.Literal("Secondary")), overview.focusTitleCopies)
        assertEquals(
            UiText.Message(
                DashboardCopyKey.SUMMARY_DANGER,
                listOf(
                    TextArg.Nested(
                        UiText.Message(
                            DashboardCopyKey.FOCUS_PAIR,
                            listOf(
                                TextArg.Nested(UiText.Literal("Legacy")),
                                TextArg.Nested(UiText.Literal("Secondary")),
                            ),
                        ),
                    ),
                ),
            ),
            overview.copy.summary,
        )
    }

    private fun contribution(
        id: String,
        canonicalTitle: String,
        status: DetectorStatus,
        typedKey: CopyKey?,
    ): DetectorSummary = DetectorSummary(
        id = DetectorId(id),
        title = canonicalTitle,
        status = status,
        headline = "Canonical $id headline",
        summary = "Canonical $id summary",
        ready = true,
        typedCopy = typedKey?.let { key ->
            object : DetectorHeadlineCopy {
                override val title: UiText = UiText.Message(key)
                override val verdict: UiText = UiText.Literal("Canonical $id verdict")
                override val summaryParagraphs: List<UiText> = emptyList()
            }
        },
    )

    private enum class TypedTitleKey : CopyKey {
        ALPHA,
        BRAVO,
        GAMMA,
    }
}
