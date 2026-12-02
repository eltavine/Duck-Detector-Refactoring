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
import com.eltavine.duckdetector.features.sui.domain.SuiStage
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
        val rows = export.blocks.filterIsInstance<ReportBlock.Rows>().single { it.title == SuiSignalGroup.BINDER.title }.rows
        assertEquals(listOf("detail"), rows.map { it.detail })
    }
    @Test fun `diagnostic failure is visible without changing verdict`() {
        val state = com.eltavine.duckdetector.features.sui.domain.SuiSignalState.DIAGNOSTIC_UNAVAILABLE
        val model = mapper.map(SuiReport(SuiStage.READY,
            listOf(SuiSignal("AB/BA", "timeout", state, SuiSignalGroup.DIAGNOSTICS)), true))
        assertEquals(DetectorStatus.allClear(), model.status)
        assertEquals("No signals observed", model.verdict)
        assertEquals("Diagnostic unavailable", model.sections.single { it.group == SuiSignalGroup.DIAGNOSTICS }.rows.single().value)
    }

    @Test fun `experimental timing is a warning in card and export`() {
        val signal = SuiSignal("AB/BA (experimental)", "D=201 ns",
            com.eltavine.duckdetector.features.sui.domain.SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY,
            SuiSignalGroup.TIMING)
        val model = mapper.map(SuiReport(SuiStage.READY, listOf(signal), true))
        assertEquals(DetectorStatus.warning(), model.status)
        assertEquals("Experimental Sui timing warning", model.verdict)
        assertEquals(DetectorStatus.warning(), model.sections.single { it.group == SuiSignalGroup.TIMING }.rows.single().status)
        assertEquals(model.status.severity, model.toDetectorReport().severity)
        assertEquals("1", model.headerFacts.single { it.fact == com.eltavine.duckdetector.features.sui.presentation.model.SuiHeaderFact.REVIEW }.value)
    }

    @Test fun `typed groups determine card and report section order`() {
        val signals = SuiSignalGroup.entries.reversed().map { SuiSignal("same label", "evidence", group = it) }
        val model = mapper.map(SuiReport(SuiStage.READY, signals, true))
        assertEquals(SuiSignalGroup.entries, model.sections.map { it.group })
        assertEquals(SuiSignalGroup.entries.map { it.title }, model.toDetectorReport().blocks
            .filterIsInstance<ReportBlock.Rows>().map { it.title })
        assertEquals(4, model.headerFacts.size)
        assertEquals(4, model.toDetectorReport().quickFacts.size)
        assertEquals("Sui", model.title)
    }
}
