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

package com.eltavine.duckdetector.features.sui.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.features.sui.domain.SuiReport
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.SuiStage
import com.eltavine.duckdetector.features.sui.presentation.copy.canonicalSectionTitle
import com.eltavine.duckdetector.features.sui.presentation.model.SuiHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Test

class SuiCardModelMapperTest {

    private val mapper = SuiCardModelMapper()

    @Test
    fun `an unprobed scan reads as not evaluated`() {
        val model = mapper.map(SuiReport(stage = SuiStage.READY, signals = emptyList(), probed = false))

        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), model.status)
        assertEquals("Not evaluated", model.verdict)
    }

    @Test
    fun `every signal becomes a row of the card and of the export`() {
        val signal = SuiSignal(label = "label", detail = "detail", group = SuiSignalGroup.BINDER)
        val model = mapper.map(SuiReport(stage = SuiStage.READY, signals = listOf(signal), probed = true))
        val export = model.toDetectorReport()

        assertEquals(listOf("label"), model.sections.single { it.group == SuiSignalGroup.BINDER }.rows.map { it.label })
        assertEquals(model.verdict, export.verdict)
        assertEquals(model.status.severity, export.severity)
        val rows = export.blocks.filterIsInstance<ReportBlock.Rows>().single { it.title == canonicalSectionTitle(SuiSignalGroup.BINDER) }.rows
        assertEquals(listOf("detail"), rows.map { it.detail })
    }
    @Test fun `diagnostic failure is visible without changing verdict`() {
        val state = SuiSignalState.DIAGNOSTIC_UNAVAILABLE
        val model = mapper.map(SuiReport(SuiStage.READY,
            listOf(SuiSignal("AB/BA", "timeout", state, SuiSignalGroup.DIAGNOSTICS)), true))
        assertEquals(DetectorStatus.allClear(), model.status)
        assertEquals("No signals observed", model.verdict)
        assertEquals("Diagnostic unavailable", model.sections.single { it.group == SuiSignalGroup.DIAGNOSTICS }.rows.single().value)
    }

    @Test fun `experimental timing stays in the card and export without affecting verdict`() {
        val signal = SuiSignal("Experimental evidence fixture", "original detail",
            SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY, SuiSignalGroup.TIMING)
        val model = mapper.map(SuiReport(SuiStage.READY, listOf(signal), true))
        val row = model.sections.single { it.group == SuiSignalGroup.TIMING }.rows.single()
        val review = model.headerFacts.single { it.fact == SuiHeaderFact.REVIEW }
        val count = model.sections.single { it.group == SuiSignalGroup.COVERAGE }.rows.single { it.label == "Signals" }
        val export = model.toDetectorReport()
        val exportRow = export.blocks.filterIsInstance<ReportBlock.Rows>()
            .single { it.title == canonicalSectionTitle(SuiSignalGroup.TIMING) }.rows.single()

        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), row.status)
        assertEquals("Experimental kernel timing", row.value)
        assertEquals(DetectorStatus.allClear(), model.status)
        assertEquals("No qualifying signals", model.verdict)
        assertEquals("0", review.value)
        assertEquals(DetectorStatus.allClear(), review.status)
        assertEquals("0", count.value)
        assertEquals(model.status.severity, export.severity)
        assertEquals(row.label, exportRow.label)
        assertEquals(row.value, exportRow.value)
        assertEquals(signal.detail, exportRow.detail)
    }

    @Test fun `formal timing and artifacts still appear and count as findings`() {
        val signals = listOf(
            SuiSignal("timing fixture", "detail", SuiSignalState.TIMING_ANOMALY, SuiSignalGroup.TIMING),
            SuiSignal("artifact fixture", "detail", SuiSignalState.ARTIFACT, SuiSignalGroup.FILES),
        )
        val model = mapper.map(SuiReport(SuiStage.READY, signals, true))
        val timing = model.sections.single { it.group == SuiSignalGroup.TIMING }.rows.single()
        val artifact = model.sections.single { it.group == SuiSignalGroup.FILES }.rows.single()

        assertEquals(DetectorStatus.danger(), timing.status)
        assertEquals(DetectorStatus.warning(), artifact.status)
        assertEquals(DetectorStatus.danger(), model.status)
        assertEquals("1", model.headerFacts.single { it.fact == SuiHeaderFact.REVIEW }.value)
        assertEquals("2", model.sections.single { it.group == SuiSignalGroup.COVERAGE }.rows.single { it.label == "Signals" }.value)
    }

    @Test fun `typed groups determine card and report section order`() {
        val signals = SuiSignalGroup.entries.reversed().map { SuiSignal("same label", "evidence", group = it) }
        val model = mapper.map(SuiReport(SuiStage.READY, signals, true))
        assertEquals(SuiSignalGroup.entries, model.sections.map { it.group })
        assertEquals(SuiSignalGroup.entries.map(::canonicalSectionTitle), model.toDetectorReport().blocks
            .filterIsInstance<ReportBlock.Rows>().map { it.title })
        assertEquals(4, model.headerFacts.size)
        assertEquals(4, model.toDetectorReport().quickFacts.size)
        assertEquals("Sui", model.title)
    }
}
