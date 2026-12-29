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

package com.eltavine.duckdetector.features.sui.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.sui.domain.SuiDetailArg
import com.eltavine.duckdetector.features.sui.domain.SuiDetailKind
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiReport
import com.eltavine.duckdetector.features.sui.domain.SuiSignalDetail
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.SuiStage
import com.eltavine.duckdetector.features.sui.domain.toDetectorStatus
import com.eltavine.duckdetector.features.sui.presentation.model.SuiHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SuiCardCopyMapperTest {
    private val mapper = SuiCardCopyMapper()
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val error = DetectorStatus.info(InfoKind.ERROR)
    private val danger = DetectorStatus.danger()
    private val warning = DetectorStatus.warning()
    private val allClear = DetectorStatus.allClear()

    @Test
    fun `loading keeps canonical card shape with pending facts and no rows`() {
        val copy = mapper.map(SuiReport.loading())
        assertEquals(message(SuiCopyKey.TITLE), copy.title)
        assertEquals(message(SuiCopyKey.SUBTITLE_LOADING), copy.subtitle)
        assertEquals(message(SuiCopyKey.VERDICT_SCANNING), copy.verdict)
        assertEquals(message(SuiCopyKey.SUMMARY_LOADING), copy.summary)
        assertTrue(copy.sections.isEmpty())
        assertEquals(SuiHeaderFact.entries, copy.headerFacts.map { it.fact })
        copy.headerFacts.forEach {
            assertEquals(factLabel(it.fact), it.label)
            assertEquals(message(SuiCopyKey.VALUE_PENDING), it.value)
            assertEquals(support, it.status)
        }
    }

    @Test
    fun `failed scan preserves raw error text and falls back to fixed message`() {
        val raw = "scan failed: errno=13; %1\$s"
        val withError = mapper.map(SuiReport.failed(raw))
        assertEquals(message(SuiCopyKey.SUBTITLE_FAILED), withError.subtitle)
        assertEquals(message(SuiCopyKey.VERDICT_SCAN_FAILED), withError.verdict)
        assertEquals(UiText.Literal(raw), withError.summary)
        assertTrue(withError.sections.isEmpty())
        withError.headerFacts.forEach {
            assertEquals(message(SuiCopyKey.VALUE_ERROR), it.value)
            assertEquals(error, it.status)
        }

        val fallback = mapper.map(SuiReport(stage = SuiStage.FAILED, signals = emptyList(), probed = false))
        assertEquals(message(SuiCopyKey.SUMMARY_FAILED_FALLBACK), fallback.summary)
    }

    @Test
    fun `ready subtitle carries nested plurals with typed binder and artifact counts`() {
        val signals = listOf(
            signal(group = SuiSignalGroup.BINDER),
            signal(group = SuiSignalGroup.BINDER),
            signal(group = SuiSignalGroup.FILES),
            signal(group = SuiSignalGroup.MOUNTS),
            signal(group = SuiSignalGroup.PROCESS),
            signal(group = SuiSignalGroup.PACKAGES),
        )
        val copy = mapper.map(ready(signals))
        assertEquals(
            message(
                SuiCopyKey.SUBTITLE_READY,
                TextArg.Nested(UiText.Plural(SuiCopyKey.SUBTITLE_BINDER_COUNT, 2L, listOf(TextArg.Count(2L)))),
                TextArg.Nested(UiText.Plural(SuiCopyKey.SUBTITLE_ARTIFACT_COUNT, 3L, listOf(TextArg.Count(3L)))),
            ),
            copy.subtitle,
        )
    }

    @Test
    fun `verdict and summary follow typed state precedence`() {
        val cases: List<Pair<List<SuiSignalState>, Pair<SuiCopyKey, SuiCopyKey>>> = listOf(
            listOf(SuiSignalState.DETECTED, SuiSignalState.TIMING_ANOMALY, SuiSignalState.ARTIFACT) to
                (SuiCopyKey.VERDICT_RUNTIME_DETECTED to SuiCopyKey.SUMMARY_DETECTED),
            listOf(SuiSignalState.TIMING_ANOMALY, SuiSignalState.ARTIFACT, SuiSignalState.UNAVAILABLE) to
                (SuiCopyKey.VERDICT_BINDER_TIMING_ANOMALY to SuiCopyKey.SUMMARY_TIMING_ANOMALY),
            listOf(SuiSignalState.ARTIFACT, SuiSignalState.UNAVAILABLE, SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY) to
                (SuiCopyKey.VERDICT_ARTIFACTS_OBSERVED to SuiCopyKey.SUMMARY_ARTIFACT),
            listOf(SuiSignalState.UNAVAILABLE, SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY) to
                (SuiCopyKey.VERDICT_INCOMPLETE_COVERAGE to SuiCopyKey.SUMMARY_UNAVAILABLE),
            listOf(SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY) to
                (SuiCopyKey.VERDICT_NO_QUALIFYING_SIGNALS to SuiCopyKey.SUMMARY_EXPERIMENTAL_TIMING),
            listOf(SuiSignalState.NOT_OBSERVED, SuiSignalState.CONTEXT) to
                (SuiCopyKey.VERDICT_NO_SIGNALS_OBSERVED to SuiCopyKey.SUMMARY_NO_EVIDENCE),
            emptyList<SuiSignalState>() to (SuiCopyKey.VERDICT_NOT_EVALUATED to SuiCopyKey.SUMMARY_NOT_PROBED),
        )
        cases.forEachIndexed { index, (states, keys) ->
            val probed = index != cases.lastIndex
            val copy = mapper.map(ready(states.map { signal(state = it) }, probed = probed))
            assertEquals("verdict for $states", message(keys.first), copy.verdict)
            assertEquals("summary for $states", message(keys.second), copy.summary)
        }
    }

    @Test
    fun `every signal state maps to authored state text and status`() {
        data class Expected(val key: SuiCopyKey, val status: DetectorStatus)
        val expected = mapOf(
            SuiSignalState.DETECTED to Expected(SuiCopyKey.STATE_DETECTED, danger),
            SuiSignalState.TIMING_ANOMALY to Expected(SuiCopyKey.STATE_TIMING_ANOMALY, danger),
            SuiSignalState.ARTIFACT to Expected(SuiCopyKey.STATE_ARTIFACT_OBSERVED, warning),
            SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY to Expected(SuiCopyKey.STATE_EXPERIMENTAL_KERNEL_TIMING, support),
            SuiSignalState.CONTEXT to Expected(SuiCopyKey.STATE_CONTEXT_ONLY, support),
            SuiSignalState.NOT_OBSERVED to Expected(SuiCopyKey.STATE_NOT_OBSERVED, allClear),
            SuiSignalState.UNAVAILABLE to Expected(SuiCopyKey.STATE_UNAVAILABLE, support),
            SuiSignalState.UNSUPPORTED to Expected(SuiCopyKey.STATE_UNSUPPORTED, support),
            SuiSignalState.DIAGNOSTIC_UNAVAILABLE to Expected(SuiCopyKey.STATE_DIAGNOSTIC_UNAVAILABLE, support),
        )
        assertEquals(SuiSignalState.entries.toSet(), expected.keys)
        expected.forEach { (state, want) ->
            val copy = mapper.map(ready(listOf(signal(state = state, group = SuiSignalGroup.DIAGNOSTICS))))
            val row = copy.sections.single { it.group == SuiSignalGroup.DIAGNOSTICS }.rows.single()
            assertEquals(message(want.key), row.value)
            assertEquals(want.status, row.status)
        }
    }

    @Test
    fun `ready clean scan counts zero and explains checked binder coverage`() {
        val copy = mapper.map(ready(listOf(signal(group = SuiSignalGroup.BINDER, state = SuiSignalState.NOT_OBSERVED))))
        val facts = copy.headerFacts.associateBy { it.fact }
        assertEquals(message(SuiCopyKey.VALUE_COUNT, TextArg.Count(0L)), facts.getValue(SuiHeaderFact.CRITICAL).value)
        assertEquals(allClear, facts.getValue(SuiHeaderFact.CRITICAL).status)
        assertEquals(message(SuiCopyKey.VALUE_COUNT, TextArg.Count(0L)), facts.getValue(SuiHeaderFact.REVIEW).value)
        assertEquals(allClear, facts.getValue(SuiHeaderFact.REVIEW).status)
        assertEquals(message(SuiCopyKey.STATE_NOT_OBSERVED), facts.getValue(SuiHeaderFact.BINDER).value)
        assertEquals(allClear, facts.getValue(SuiHeaderFact.BINDER).status)
        assertEquals(message(SuiCopyKey.VALUE_CHECKED), facts.getValue(SuiHeaderFact.COVERAGE).value)
        assertEquals(allClear, facts.getValue(SuiHeaderFact.COVERAGE).status)
        val coverage = copy.sections.single { it.group == SuiSignalGroup.COVERAGE }
        assertEquals(
            listOf(
                SuiDetailRowCopy(message(SuiCopyKey.FACT_COVERAGE), message(SuiCopyKey.VALUE_CHECKED), allClear),
                SuiDetailRowCopy(
                    message(SuiCopyKey.ROW_SIGNALS),
                    message(SuiCopyKey.VALUE_COUNT, TextArg.Count(0L)),
                    allClear,
                ),
            ),
            coverage.rows,
        )
    }

    @Test
    fun `ready findings count as typed header values while incomplete coverage marks partials as na`() {
        val report = ready(
            listOf(
                signal(group = SuiSignalGroup.BINDER, state = SuiSignalState.DETECTED),
                signal(group = SuiSignalGroup.TIMING, state = SuiSignalState.TIMING_ANOMALY),
                signal(group = SuiSignalGroup.FILES, state = SuiSignalState.ARTIFACT),
                signal(group = SuiSignalGroup.PROCESS, state = SuiSignalState.UNAVAILABLE),
            ),
        )
        val facts = mapper.map(report).headerFacts.associateBy { it.fact }
        assertEquals(message(SuiCopyKey.VALUE_COUNT, TextArg.Count(2L)), facts.getValue(SuiHeaderFact.CRITICAL).value)
        assertEquals(danger, facts.getValue(SuiHeaderFact.CRITICAL).status)
        assertEquals(message(SuiCopyKey.VALUE_COUNT, TextArg.Count(1L)), facts.getValue(SuiHeaderFact.REVIEW).value)
        assertEquals(warning, facts.getValue(SuiHeaderFact.REVIEW).status)
        assertEquals(message(SuiCopyKey.VALUE_COUNT, TextArg.Count(1L)), facts.getValue(SuiHeaderFact.BINDER).value)
        assertEquals(danger, facts.getValue(SuiHeaderFact.BINDER).status)
        assertEquals(message(SuiCopyKey.VALUE_PARTIAL), facts.getValue(SuiHeaderFact.COVERAGE).value)
        assertEquals(support, facts.getValue(SuiHeaderFact.COVERAGE).status)

        val limited = mapper.map(ready(listOf(signal(state = SuiSignalState.UNAVAILABLE))))
        val limitedFacts = limited.headerFacts.associateBy { it.fact }
        assertEquals(message(SuiCopyKey.VALUE_NA), limitedFacts.getValue(SuiHeaderFact.CRITICAL).value)
        assertEquals(support, limitedFacts.getValue(SuiHeaderFact.CRITICAL).status)
        assertEquals(message(SuiCopyKey.VALUE_NA), limitedFacts.getValue(SuiHeaderFact.REVIEW).value)
        assertEquals(support, limitedFacts.getValue(SuiHeaderFact.REVIEW).status)
        assertEquals(message(SuiCopyKey.VALUE_NA), limitedFacts.getValue(SuiHeaderFact.BINDER).value)
        assertEquals(support, limitedFacts.getValue(SuiHeaderFact.BINDER).status)
    }

    @Test
    fun `not probed scan reports unavailable coverage without claiming absence`() {
        val report = SuiReport(stage = SuiStage.READY, signals = emptyList(), probed = false)
        val copy = mapper.map(report)
        val facts = copy.headerFacts.associateBy { it.fact }
        listOf(SuiHeaderFact.CRITICAL, SuiHeaderFact.REVIEW, SuiHeaderFact.BINDER).forEach {
            assertEquals(message(SuiCopyKey.VALUE_NA), facts.getValue(it).value)
            assertEquals(support, facts.getValue(it).status)
        }
        assertEquals(message(SuiCopyKey.STATE_UNAVAILABLE), facts.getValue(SuiHeaderFact.COVERAGE).value)
        assertEquals(support, facts.getValue(SuiHeaderFact.COVERAGE).status)
        val rows = copy.sections.single().rows
        assertEquals(SuiDetailRowCopy(message(SuiCopyKey.FACT_COVERAGE), message(SuiCopyKey.STATE_UNAVAILABLE), support), rows[0])
        assertEquals(
            SuiDetailRowCopy(
                message(SuiCopyKey.ROW_SIGNALS),
                message(SuiCopyKey.VALUE_COUNT, TextArg.Count(0L)),
                report.toDetectorStatus(),
            ),
            rows[1],
        )
        assertEquals(support, rows[1].status)
    }

    @Test
    fun `binder header distinguishes observed absence hits and unavailable checks`() {
        fun binderOf(vararg states: Pair<SuiSignalGroup, SuiSignalState>): SuiHeaderFactCopy =
            mapper.map(ready(states.map { signal(group = it.first, state = it.second) }))
                .headerFacts.single { it.fact == SuiHeaderFact.BINDER }

        binderOf(SuiSignalGroup.BINDER to SuiSignalState.DETECTED, SuiSignalGroup.BINDER to SuiSignalState.NOT_OBSERVED).let {
            assertEquals(message(SuiCopyKey.VALUE_COUNT, TextArg.Count(1L)), it.value)
            assertEquals(danger, it.status)
        }
        binderOf(SuiSignalGroup.BINDER to SuiSignalState.NOT_OBSERVED, SuiSignalGroup.BINDER to SuiSignalState.CONTEXT).let {
            assertEquals(message(SuiCopyKey.STATE_NOT_OBSERVED), it.value)
            assertEquals(allClear, it.status)
        }
        binderOf(SuiSignalGroup.BINDER to SuiSignalState.NOT_OBSERVED, SuiSignalGroup.BINDER to SuiSignalState.UNAVAILABLE).let {
            assertEquals(message(SuiCopyKey.VALUE_NA), it.value)
            assertEquals(support, it.status)
        }
        binderOf(SuiSignalGroup.BINDER to SuiSignalState.CONTEXT).let {
            assertEquals(message(SuiCopyKey.VALUE_NA), it.value)
            assertEquals(support, it.status)
        }
        binderOf(SuiSignalGroup.BINDER to SuiSignalState.NOT_OBSERVED, SuiSignalGroup.FILES to SuiSignalState.UNAVAILABLE).let {
            assertEquals(message(SuiCopyKey.STATE_NOT_OBSERVED), it.value)
            assertEquals(allClear, it.status)
        }
    }

}
