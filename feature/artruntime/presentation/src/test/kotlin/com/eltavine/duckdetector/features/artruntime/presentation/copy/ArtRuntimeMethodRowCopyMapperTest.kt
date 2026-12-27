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

package com.eltavine.duckdetector.features.artruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodDetail
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodOutcome
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodResult
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodSummary
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeProbeKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeStage
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeRowIcon
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ArtRuntimeMethodRowCopyMapperTest {
    private val mapper = ArtRuntimeRowCopyMapper()

    @Test
    fun `loading and failed stages enumerate every probe with typed placeholders`() {
        val cases = listOf(
            ArtRuntimeReport.loading() to (ArtRuntimeCopyKey.VALUE_PENDING to DetectorStatus.info(InfoKind.SUPPORT)),
            ArtRuntimeReport.failed("io").copy(stage = ArtRuntimeStage.FAILED) to
                (ArtRuntimeCopyKey.VALUE_ERROR to DetectorStatus.info(InfoKind.ERROR)),
        )
        for ((report, expected) in cases) {
            val rows = mapper.methodRows(report)
            assertEquals(ArtRuntimeProbeKind.entries, rows.indices.map { ArtRuntimeProbeKind.entries[it] })
            for ((index, row) in rows.withIndex()) {
                val probe = ArtRuntimeProbeKind.entries[index]
                assertMessage(row.label, probe.labelKey())
                assertMessage(row.value, expected.first)
                assertStatus(row.status, expected.second)
                assertEquals(probe.icon(), row.icon)
                assertNull(row.detail)
            }
        }
    }

    @Test
    fun `unknown method copy keeps raw summary and detail while localizing probe and outcome`() {
        val cases = listOf(
            RowCase(ArtRuntimeProbeKind.METHOD_MODIFIERS, ArtRuntimeMethodOutcome.CLEAN, DetectorStatus.allClear()),
            RowCase(ArtRuntimeProbeKind.DEBUGGER_TRACER, ArtRuntimeMethodOutcome.WARNING, DetectorStatus.warning()),
            RowCase(ArtRuntimeProbeKind.TASK_THREADS, ArtRuntimeMethodOutcome.DETECTED, DetectorStatus.danger()),
            RowCase(ArtRuntimeProbeKind.TASK_THREADS, ArtRuntimeMethodOutcome.SUPPORT, DetectorStatus.info(InfoKind.SUPPORT)),
        )
        for (case in cases) {
            val method = ArtRuntimeMethodResult(
                probe = case.probe,
                summary = "legacy summary %s",
                outcome = case.outcome,
                detail = "legacy detail 0x10",
            )
            val row = mapper.methodRows(cleanReport().copy(methods = listOf(method))).single()
            assertMessage(row.label, case.probe.labelKey())
            assertLiteral(row.value, "legacy summary %s")
            assertLiteral(row.detail, "legacy detail 0x10")
            assertStatus(row.status, case.status)
            assertEquals(case.probe.icon(), row.icon)
        }
    }

    @Test
    fun `every typed method summary maps counts to plural-neutral message arguments`() {
        val cases = listOf<Pair<ArtRuntimeMethodSummary, UiText>>(
            ArtRuntimeMethodSummary.NativeFlagged(3) to message(ArtRuntimeCopyKey.VALUE_NATIVE_FLAGGED, counted(3)),
            ArtRuntimeMethodSummary.Unavailable to message(ArtRuntimeCopyKey.VALUE_UNAVAILABLE),
            ArtRuntimeMethodSummary.CountPartial(4, 5) to
                message(ArtRuntimeCopyKey.VALUE_AUDITED_PARTIAL, counted(4), counted(5)),
            ArtRuntimeMethodSummary.CleanWithCount(5) to
                message(ArtRuntimeCopyKey.VALUE_CLEAN_COUNT, counted(5)),
            ArtRuntimeMethodSummary.Clean to message(ArtRuntimeCopyKey.VALUE_CLEAN),
            ArtRuntimeMethodSummary.Attached to message(ArtRuntimeCopyKey.VALUE_ATTACHED),
            ArtRuntimeMethodSummary.Review to message(ArtRuntimeCopyKey.VALUE_REVIEW),
            ArtRuntimeMethodSummary.TracerPartial to message(ArtRuntimeCopyKey.VALUE_PARTIAL_STATUS),
            ArtRuntimeMethodSummary.AgentHit to message(ArtRuntimeCopyKey.VALUE_AGENT_HIT),
            ArtRuntimeMethodSummary.GlibPair to message(ArtRuntimeCopyKey.VALUE_GLIB_PAIR),
            ArtRuntimeMethodSummary.ReadPartial(4, 2) to
                message(ArtRuntimeCopyKey.VALUE_UNREADABLE_TASKS, counted(4), counted(2)),
        )
        for ((summary, expected) in cases) {
            val method = ArtRuntimeMethodResult(
                probe = ArtRuntimeProbeKind.METHOD_MODIFIERS,
                summary = "legacy summary",
                outcome = ArtRuntimeMethodOutcome.SUPPORT,
                detail = "legacy detail",
                summaryCopy = summary,
            )
            val row = mapper.methodRows(cleanReport().copy(methods = listOf(method))).single()
            assertEquals("summary $summary", expected, row.value)
            assertLiteral(row.detail, "legacy detail")
            assertMessage(row.label, ArtRuntimeCopyKey.PROBE_METHOD_MODIFIERS)
            assertStatus(row.status, DetectorStatus.info(InfoKind.SUPPORT))
        }
    }

    @Test
    fun `every typed method detail maps to its fixed explanation and raw summary remains literal`() {
        val details = listOf(
            ArtRuntimeMethodDetail.MODIFIER_FLAGS to ArtRuntimeCopyKey.METHOD_DETAIL_MODIFIERS,
            ArtRuntimeMethodDetail.DEBUGGER_TRACER to ArtRuntimeCopyKey.METHOD_DETAIL_DEBUGGER,
            ArtRuntimeMethodDetail.TASK_THREADS to ArtRuntimeCopyKey.METHOD_DETAIL_THREADS,
        )
        for ((detail, expectedKey) in details) {
            val method = ArtRuntimeMethodResult(
                probe = ArtRuntimeProbeKind.DEBUGGER_TRACER,
                summary = "raw summary",
                outcome = ArtRuntimeMethodOutcome.DETECTED,
                detail = "raw detail",
                detailCopy = detail,
            )
            val row = mapper.methodRows(cleanReport().copy(methods = listOf(method))).single()
            assertLiteral(row.value, "raw summary")
            assertMessage(row.detail, expectedKey)
            assertMessage(row.label, ArtRuntimeCopyKey.PROBE_DEBUGGER_TRACER)
            assertStatus(row.status, DetectorStatus.danger())
            assertEquals(ArtRuntimeRowIcon.DEBUGGER, row.icon)
        }
    }

    private fun ArtRuntimeProbeKind.labelKey(): ArtRuntimeCopyKey = when (this) {
        ArtRuntimeProbeKind.METHOD_MODIFIERS -> ArtRuntimeCopyKey.PROBE_METHOD_MODIFIERS
        ArtRuntimeProbeKind.DEBUGGER_TRACER -> ArtRuntimeCopyKey.PROBE_DEBUGGER_TRACER
        ArtRuntimeProbeKind.TASK_THREADS -> ArtRuntimeCopyKey.PROBE_TASK_THREADS
    }

    private fun ArtRuntimeProbeKind.icon(): ArtRuntimeRowIcon = when (this) {
        ArtRuntimeProbeKind.METHOD_MODIFIERS -> ArtRuntimeRowIcon.METHOD_FLAG
        ArtRuntimeProbeKind.DEBUGGER_TRACER -> ArtRuntimeRowIcon.DEBUGGER
        ArtRuntimeProbeKind.TASK_THREADS -> ArtRuntimeRowIcon.THREADS
    }

    private data class RowCase(
        val probe: ArtRuntimeProbeKind,
        val outcome: ArtRuntimeMethodOutcome,
        val status: DetectorStatus,
    )
}
