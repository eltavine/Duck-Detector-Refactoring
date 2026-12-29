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

package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.features.su.domain.SuFailureKind
import com.eltavine.duckdetector.features.su.domain.SuReport
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class SuFailureCopyTest {

    @Test
    fun `typed fixed fallback localizes every failed explanation`() {
        val report = SuReport.scanFailed()

        assertEquals(SuStage.FAILED, report.stage)
        assertEquals(SuFailureKind.SCAN_FAILED, report.failureKind)
        assertEquals("SU scan failed.", report.errorMessage)

        val copy = SuCardCopyMapper().map(report)
        val localized = UiText.Message(SuCopyKey.ERROR_SCAN_FAILED)
        assertEquals(localized, copy.summary)
        assertEquals(localized, copy.impactItems.single().text)
        assertEquals(listOf(localized, localized), copy.artifactRows.map { it.detail })
        assertEquals(listOf(localized, localized, localized), copy.contextRows.map { it.detail })
        assertFalse(UiText.Literal("SU scan failed.") in copy.allTexts())
    }

    @Test
    fun `raw exception message stays literal even when it matches the English fallback`() {
        val raw = "SU scan failed."
        val report = SuReport.failed(raw)

        assertEquals(SuFailureKind.MESSAGE, report.failureKind)
        val copy = SuCardCopyMapper().map(report)
        val literal = UiText.Literal(raw)
        assertEquals(literal, copy.summary)
        assertEquals(literal, copy.impactItems.single().text)
        assertEquals(listOf(literal, literal), copy.artifactRows.map { it.detail })
        assertEquals(listOf(literal, literal, literal), copy.contextRows.map { it.detail })
        assertFalse(UiText.Message(SuCopyKey.ERROR_SCAN_FAILED) in copy.allTexts())
    }

    @Test
    fun `legacy failed report without message keeps its existing fallbacks and absent row details`() {
        val copy = suCopy(stage = SuStage.FAILED, errorMessage = null)

        assertEquals(UiText.Message(SuCopyKey.SUMMARY_FAILED), copy.summary)
        assertEquals(UiText.Message(SuCopyKey.IMPACT_SCAN_FAILED), copy.impactItems.single().text)
        (copy.artifactRows + copy.contextRows).forEach { row -> assertNull(row.detail) }
    }

    @Test
    fun `typed fixed fallback does not change canonical English model or export`() {
        val legacyModel = SuCardModelMapper().map(SuReport.failed("SU scan failed."))
        val typedModel = SuCardModelMapper().map(SuReport.scanFailed())

        assertEquals(legacyModel.title, typedModel.title)
        assertEquals(legacyModel.subtitle, typedModel.subtitle)
        assertEquals(legacyModel.status, typedModel.status)
        assertEquals(legacyModel.verdict, typedModel.verdict)
        assertEquals(legacyModel.summary, typedModel.summary)
        assertEquals(legacyModel.headerFacts, typedModel.headerFacts)
        assertEquals(legacyModel.artifactRows, typedModel.artifactRows)
        assertEquals(legacyModel.contextRows, typedModel.contextRows)
        assertEquals(legacyModel.impactItems, typedModel.impactItems)
        assertEquals(legacyModel.methodRows, typedModel.methodRows)
        assertEquals(legacyModel.scanRows, typedModel.scanRows)
        assertEquals("SU scan failed.", typedModel.summary)
        assertEquals("SU scan failed.", typedModel.impactItems.single().text)
        assertEquals(
            List(5) { "SU scan failed." },
            typedModel.artifactRows.map { it.detail } + typedModel.contextRows.map { it.detail },
        )
        assertEquals(
            legacyModel.toDetectorReport().snapshot(),
            typedModel.toDetectorReport().snapshot(),
        )
    }

    @Test
    fun `raw exception export still carries the original technical message`() {
        val raw = "stat /system/xbin/su: EACCES (permission denied)"
        val export = SuCardModelMapper().map(SuReport.failed(raw)).toDetectorReport()

        assertEquals("SU scan failed", export.verdict)
        val blocks = export.blocks.associateBy { it.title }
        val artifacts = blocks.getValue("Artifacts") as ReportBlock.Rows
        val context = blocks.getValue("Context") as ReportBlock.Rows
        val impact = blocks.getValue("Impact & Guidance") as ReportBlock.Bullets
        assertEquals(listOf(raw, raw), artifacts.rows.map { it.detail })
        assertEquals(listOf(raw, raw, raw), context.rows.map { it.detail })
        assertEquals(listOf(raw), impact.items)
    }

    private fun DetectorReport.snapshot() = listOf(
        title,
        verdict,
        severity,
        quickFacts.map { it.label to it.value },
        blocks.map { it.snapshot() },
    )

    private fun ReportBlock.snapshot(): List<Any?> = when (this) {
        is ReportBlock.Rows -> listOf("Rows", title, rows.map { Triple(it.label, it.value, it.detail) })
        is ReportBlock.Bullets -> listOf("Bullets", title, items)
        is ReportBlock.Verbatim -> listOf("Verbatim", title, lines)
    }
}
