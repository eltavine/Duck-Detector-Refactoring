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
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardCopyKey
import com.eltavine.duckdetector.features.dashboard.presentation.copy.DashboardFindingContentCopy
import com.eltavine.duckdetector.features.dashboard.presentation.model.buildDashboardFindings
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Detector keys come from another feature's presentation catalog, not from the dashboard's own
 * [DashboardCopyKey]. The enum below stands in for such a foreign key at this boundary; the app
 * root resolver merges every feature catalog before it reaches the dashboard.
 */
class DashboardDetectorCopyResolutionTest {

    @Test
    fun `typed detector copy resolves foreign keys through the global resolver`() {
        val typed = FakeDetectorCopy(
            title = UiText.Message(ForeignDetectorCopyKey.TITLE),
            verdict = UiText.Message(ForeignDetectorCopyKey.VERDICT),
            summaryParagraphs = listOf(UiText.Literal("Full card summary")),
            findingDetail = UiText.Message(ForeignDetectorCopyKey.DETAIL),
        )
        val finding = buildDashboardFindings(listOf(summary(typed))).single()
        val content = finding.copy.content as DashboardFindingContentCopy.DetectorSourced
        val resolver = MergedCatalogResolver(ENGLISH_MESSAGES)

        assertEquals("Detector title", resolver.resolve(content.title))
        assertEquals("Detector verdict", resolver.resolve(content.headline))
        assertEquals("Detector detail", content.detail.map(resolver::resolve).single())
        assertEquals("High", resolver.resolve(finding.copy.severityLabel))
    }

    @Test
    fun `typed detector copy without a finding detail keeps its summary paragraphs`() {
        val typed = FakeDetectorCopy(
            title = UiText.Message(ForeignDetectorCopyKey.TITLE),
            verdict = UiText.Message(ForeignDetectorCopyKey.VERDICT),
            summaryParagraphs = listOf(
                UiText.Message(ForeignDetectorCopyKey.PARAGRAPH_ONE),
                UiText.Message(ForeignDetectorCopyKey.PARAGRAPH_TWO),
            ),
        )
        val finding = buildDashboardFindings(listOf(summary(typed))).single()
        val content = finding.copy.content as DashboardFindingContentCopy.DetectorSourced
        val resolver = MergedCatalogResolver(ENGLISH_MESSAGES)

        assertEquals(
            listOf("First paragraph", "Second paragraph"),
            content.detail.map(resolver::resolve),
        )
        assertEquals("Canonical detail", finding.detail)
        assertEquals("Canonical summary", summary(typed).summary)
    }

    @Test
    fun `a detector without typed copy publishes only literal canonical fallbacks`() {
        val finding = buildDashboardFindings(listOf(summary(typedCopy = null))).single()
        val content = finding.copy.content as DashboardFindingContentCopy.DetectorSourced
        val resolver = MergedCatalogResolver(ENGLISH_MESSAGES)

        assertEquals("Canonical title", resolver.resolve(content.title))
        assertEquals(UiText.Literal("Canonical headline"), content.headline)
        assertEquals(listOf(UiText.Literal("Canonical detail")), content.detail)
    }

    private fun summary(typedCopy: DetectorHeadlineCopy?): DetectorSummary = DetectorSummary(
        id = DetectorId("tee"),
        title = "Canonical title",
        status = DetectorStatus.danger(),
        headline = "Canonical headline",
        summary = "Canonical summary",
        ready = true,
        findingDetail = "Canonical detail",
        typedCopy = typedCopy,
    )

    private class FakeDetectorCopy(
        override val title: UiText,
        override val verdict: UiText,
        override val summaryParagraphs: List<UiText>,
        override val findingDetail: UiText? = null,
    ) : DetectorHeadlineCopy

    private enum class ForeignDetectorCopyKey : CopyKey {
        TITLE,
        VERDICT,
        DETAIL,
        PARAGRAPH_ONE,
        PARAGRAPH_TWO,
    }

    private class MergedCatalogResolver(private val messages: Map<CopyKey, String>) : CopyResolver {
        override fun resolve(text: UiText): String = when (text) {
            is UiText.Literal -> text.value
            is UiText.Message -> format(text.key, text.args)
            is UiText.Plural -> format(text.key, text.args)
        }

        private fun format(key: CopyKey, args: List<TextArg>): String {
            var rendered = messages[key] ?: error("No merged catalog template for $key")
            args.forEachIndexed { index, argument ->
                val value = when (argument) {
                    is TextArg.Literal -> argument.value
                    is TextArg.Count -> argument.value.toString()
                    is TextArg.Nested -> resolve(argument.text)
                }
                rendered = rendered.replace("%${index + 1}\$s", value)
            }
            check(!rendered.contains("%")) { "Unresolved placeholder in $rendered" }
            return rendered
        }
    }

    private companion object {
        val ENGLISH_MESSAGES: Map<CopyKey, String> = mapOf(
            ForeignDetectorCopyKey.TITLE to "Detector title",
            ForeignDetectorCopyKey.VERDICT to "Detector verdict",
            ForeignDetectorCopyKey.DETAIL to "Detector detail",
            ForeignDetectorCopyKey.PARAGRAPH_ONE to "First paragraph",
            ForeignDetectorCopyKey.PARAGRAPH_TWO to "Second paragraph",
            DashboardCopyKey.SEVERITY_HIGH to "High",
        )
    }
}
