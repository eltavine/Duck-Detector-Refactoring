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

package com.eltavine.duckdetector.features.dashboard.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.copy.DetectorHeadlineCopy
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.features.dashboard.presentation.model.OverviewVerdict
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardOverview
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class DashboardFocusCopyResolutionTest {

    @Test
    fun `double focus resolves detector typed titles in english and chinese without changing canonical export`() {
        val overview = buildDashboardOverview(
            listOf(
                summary("tee", "TEE", DetectorStatus.danger(), FocusTitleKey.TEE),
                summary("soter", "Soter", DetectorStatus.warning(), FocusTitleKey.SOTER),
            ),
        )

        assertEquals("Danger", overview.headline)
        assertEquals("Start with TEE and Soter.", overview.summary)
        assertEquals(listOf("TEE", "Soter"), overview.focusTitles)
        assertEquals("Danger", english.resolve(overview.copy.headline))
        assertEquals("危险", chinese.resolve(overview.copy.headline))
        assertEquals(
            "Start with Trusted execution environment and Soter keystore.",
            english.resolve(overview.copy.summary),
        )
        assertEquals(
            "请优先查看 可信执行环境 和 Soter 密钥库。",
            chinese.resolve(overview.copy.summary),
        )
        assertEquals("Start with TEE and Soter.", overview.summary)
    }

    @Test
    fun `single focus resolves detector typed titles for danger warning and info in both locales`() {
        data class Case(
            val id: String,
            val canonicalTitle: String,
            val status: DetectorStatus,
            val typedKey: FocusTitleKey,
            val englishCanonical: String,
            val englishTyped: String,
            val chineseTyped: String,
        )

        val cases = listOf(
            Case(
                id = "tee",
                canonicalTitle = "TEE",
                status = DetectorStatus.danger(),
                typedKey = FocusTitleKey.TEE,
                englishCanonical = "Start with TEE.",
                englishTyped = "Start with Trusted execution environment.",
                chineseTyped = "请优先查看 可信执行环境。",
            ),
            Case(
                id = "soter",
                canonicalTitle = "Soter",
                status = DetectorStatus.warning(),
                typedKey = FocusTitleKey.SOTER,
                englishCanonical = "Review Soter next.",
                englishTyped = "Review Soter keystore next.",
                chineseTyped = "接下来请检查 Soter 密钥库。",
            ),
            Case(
                id = "suspicious",
                canonicalTitle = "Suspicious artifacts",
                status = DetectorStatus.info(InfoKind.ERROR),
                typedKey = FocusTitleKey.SUSPICIOUS,
                englishCanonical = "Suspicious artifacts need more context before treating results as clean.",
                englishTyped = "Suspicious system artifacts need more context before treating results as clean.",
                chineseTyped = "需要更多上下文才能将 可疑系统痕迹 的结果判定为无异常。",
            ),
        )

        for (case in cases) {
            val overview = buildDashboardOverview(
                listOf(summary(case.id, case.canonicalTitle, case.status, case.typedKey)),
            )
            assertEquals(case.englishCanonical, overview.summary)
            assertEquals(case.englishTyped, english.resolve(overview.copy.summary))
            assertEquals(case.chineseTyped, chinese.resolve(overview.copy.summary))
        }
    }

    @Test
    fun `multiple prioritized contributions include only the first two typed titles`() {
        val overview = buildDashboardOverview(
            listOf(
                summary("charlie", "Charlie", DetectorStatus.danger(), FocusTitleKey.SUSPICIOUS),
                summary("alpha", "Alpha", DetectorStatus.danger(), FocusTitleKey.TEE),
                summary("bravo", "Bravo", DetectorStatus.danger(), FocusTitleKey.SOTER),
            ),
        )

        assertEquals(OverviewVerdict.DANGER, overview.verdict)
        assertEquals("Start with Alpha and Bravo.", overview.summary)
        assertEquals(listOf("Alpha", "Bravo"), overview.focusTitles)
        assertEquals(
            "Start with Trusted execution environment and Soter keystore.",
            english.resolve(overview.copy.summary),
        )
        assertEquals(
            "请优先查看 可信执行环境 和 Soter 密钥库。",
            chinese.resolve(overview.copy.summary),
        )
        assertFalse(english.resolve(overview.copy.summary).contains("Suspicious system artifacts"))
        assertFalse(chinese.resolve(overview.copy.summary).contains("可疑系统痕迹"))
    }

    @Test
    fun `unknown typed title falls back to its canonical literal beside a localized title`() {
        val overview = buildDashboardOverview(
            listOf(
                summary("legacy", "Legacy detector", DetectorStatus.danger(), typedKey = null),
                summary("tee", "Alpha", DetectorStatus.danger(), FocusTitleKey.TEE),
            ),
        )

        assertEquals("Start with Alpha and Legacy detector.", overview.summary)
        assertEquals(listOf("Alpha", "Legacy detector"), overview.focusTitles)
        assertEquals(
            "Start with Trusted execution environment and Legacy detector.",
            english.resolve(overview.copy.summary),
        )
        assertEquals(
            "请优先查看 可信执行环境 和 Legacy detector。",
            chinese.resolve(overview.copy.summary),
        )
    }

    @Test
    fun `untyped focus carries canonical titles as literals through both locale templates`() {
        val overview = buildDashboardOverview(
            listOf(
                summary("tee", "TEE", DetectorStatus.danger(), typedKey = null),
                summary("soter", "Soter", DetectorStatus.warning(), typedKey = null),
            ),
        )

        assertEquals("Start with TEE and Soter.", english.resolve(overview.copy.summary))
        assertEquals("请优先查看 TEE 和 Soter。", chinese.resolve(overview.copy.summary))
        assertEquals("Start with TEE and Soter.", overview.summary)
    }

    private fun summary(
        id: String,
        canonicalTitle: String,
        status: DetectorStatus,
        typedKey: FocusTitleKey?,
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
                override val verdict: UiText = UiText.Literal("Typed verdict")
                override val summaryParagraphs: List<UiText> = emptyList()
            }
        },
    )

    private enum class FocusTitleKey : CopyKey {
        TEE,
        SOTER,
        SUSPICIOUS,
    }

    private companion object {
        val englishTitles: Map<CopyKey, String> = mapOf(
            FocusTitleKey.TEE to "Trusted execution environment",
            FocusTitleKey.SOTER to "Soter keystore",
            FocusTitleKey.SUSPICIOUS to "Suspicious system artifacts",
        )
        val chineseTitles: Map<CopyKey, String> = mapOf(
            FocusTitleKey.TEE to "可信执行环境",
            FocusTitleKey.SOTER to "Soter 密钥库",
            FocusTitleKey.SUSPICIOUS to "可疑系统痕迹",
        )
        val english: CopyResolver = resolverFor(DashboardCopyTestResources.DEFAULT_LOCALE, englishTitles)
        val chinese: CopyResolver = resolverFor(
            DashboardCopyTestResources.SIMPLIFIED_CHINESE,
            chineseTitles,
        )

        fun resolverFor(localeDir: String, titles: Map<CopyKey, String>): CopyResolver =
            DashboardTemplateCopyResolver(
                templates = DashboardCopyTestResources.stringTemplates(localeDir),
                locale = if (localeDir == DashboardCopyTestResources.SIMPLIFIED_CHINESE) {
                    Locale.SIMPLIFIED_CHINESE
                } else {
                    Locale.US
                },
                externalTemplates = titles,
            )
    }
}
