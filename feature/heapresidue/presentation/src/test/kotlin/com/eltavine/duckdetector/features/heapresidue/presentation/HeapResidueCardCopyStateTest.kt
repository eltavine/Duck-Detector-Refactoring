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

package com.eltavine.duckdetector.features.heapresidue.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.heapresidue.domain.*
import com.eltavine.duckdetector.features.heapresidue.presentation.copy.HeapResidueCopyKey
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueCardCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class HeapResidueCardCopyStateTest {
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val error = DetectorStatus.info(InfoKind.ERROR)
    private val signal = HeapResidueSignal("com.target.app", setOf(HeapResidueArgument.NICE_NAME))

    private fun copyOf(report: HeapResidueReport): HeapResidueCardCopy =
        HeapResidueCardModelMapper().map(report).cardCopy

    @Test
    fun identityAndSectionHeadingsUseOwnTypedKeysThroughCanonicalMapper() {
        val model = HeapResidueCardModelMapper().map(HeapResidueReport.loading())
        val copy = model.cardCopy
        assertEquals(HeapResidueCardCopyMapper().map(HeapResidueReport.loading()), copy)
        assertEquals("Zygote heap residue", model.title)
        copy.title.assertMessage(HeapResidueCopyKey.TITLE)
        copy.subtitle.assertMessage(HeapResidueCopyKey.SUBTITLE)
        copy.sections.signals.assertMessage(HeapResidueCopyKey.SECTION_SIGNALS)
        copy.sections.impact.assertMessage(HeapResidueCopyKey.SECTION_IMPACT)
        copy.sections.methods.assertMessage(HeapResidueCopyKey.SECTION_METHODS)
        copy.sections.scan.assertMessage(HeapResidueCopyKey.SECTION_SCAN)
    }

    @Test
    fun verdictCoversLoadingFailedAndEveryReadyOutcome() {
        copyOf(HeapResidueReport.loading()).verdict.assertMessage(HeapResidueCopyKey.VERDICT_SCANNING)
        copyOf(HeapResidueReport(HeapResidueStage.FAILED)).verdict
            .assertMessage(HeapResidueCopyKey.VERDICT_PROBE_UNAVAILABLE)
        copyOf(HeapResidueReport.failed("IOException")).verdict
            .assertMessage(HeapResidueCopyKey.VERDICT_PROBE_UNAVAILABLE)
        val readyVerdicts = mapOf(
            HeapResidueOutcome.NOT_EVALUATED to HeapResidueCopyKey.VERDICT_NOT_EVALUATED,
            HeapResidueOutcome.UNSUPPORTED to HeapResidueCopyKey.VERDICT_UNSUPPORTED,
            HeapResidueOutcome.UNAVAILABLE to HeapResidueCopyKey.VERDICT_PROBE_UNAVAILABLE,
            HeapResidueOutcome.INCONCLUSIVE to HeapResidueCopyKey.VERDICT_INCONCLUSIVE,
            HeapResidueOutcome.NOT_OBSERVED to HeapResidueCopyKey.VERDICT_NO_TARGET_TRACE,
            HeapResidueOutcome.OBSERVED to HeapResidueCopyKey.VERDICT_TARGET_TRACES_OBSERVED,
        )
        readyVerdicts.forEach { (outcome, key) ->
            copyOf(HeapResidueReport(HeapResidueStage.READY, outcome)).verdict.assertMessage(key)
        }
    }

    @Test
    fun summaryCoversEveryStateAndKeepsProbeErrorLiteral() {
        copyOf(HeapResidueReport.loading()).summary.assertMessage(HeapResidueCopyKey.SUMMARY_LOADING)
        copyOf(HeapResidueReport(HeapResidueStage.FAILED)).summary.assertMessage(HeapResidueCopyKey.SUMMARY_FAILED)
        val rawError = "dump failed: /proc/1234/status (IOException)"
        copyOf(HeapResidueReport.failed(rawError)).summary.assertLiteral(rawError)
        copyOf(HeapResidueReport.failed("SUMMARY_LOADING")).summary.assertLiteral("SUMMARY_LOADING")
        val readySummaries = mapOf(
            HeapResidueOutcome.NOT_EVALUATED to HeapResidueCopyKey.SUMMARY_NOT_EVALUATED,
            HeapResidueOutcome.UNSUPPORTED to HeapResidueCopyKey.SUMMARY_UNSUPPORTED,
            HeapResidueOutcome.UNAVAILABLE to HeapResidueCopyKey.SUMMARY_UNAVAILABLE,
            HeapResidueOutcome.INCONCLUSIVE to HeapResidueCopyKey.SUMMARY_INCONCLUSIVE,
            HeapResidueOutcome.OBSERVED to HeapResidueCopyKey.SUMMARY_OBSERVED,
            HeapResidueOutcome.NOT_OBSERVED to HeapResidueCopyKey.SUMMARY_NOT_OBSERVED,
        )
        readySummaries.forEach { (outcome, key) ->
            copyOf(HeapResidueReport(HeapResidueStage.READY, outcome)).summary.assertMessage(key)
        }
    }

    @Test
    fun typedCaptureTimeoutUsesCopyKeyInSummaryAndProbeDetail() {
        val report = HeapResidueReport.captureTimedOut()
        val copy = copyOf(report)
        copy.summary.assertMessage(HeapResidueCopyKey.FAILURE_CAPTURE_TIMEOUT)
        val detail = copy.scanRows.last()
        detail.label.assertMessage(HeapResidueCopyKey.ROW_PROBE_DETAIL)
        detail.value.assertMessage(HeapResidueCopyKey.FAILURE_CAPTURE_TIMEOUT)
        assertEquals(error, detail.status)
        assertEquals("Heap capture timed out", report.errorMessage)
    }

    @Test
    fun rawTimeoutTextAndReadyDiagnosticsStayLiteral() {
        val raw = "Heap capture timed out"
        val failedRaw = copyOf(HeapResidueReport.failed(raw))
        failedRaw.summary.assertLiteral(raw)
        failedRaw.scanRows.last().value.assertLiteral(raw)

        val readyCopy = copyOf(
            HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.UNAVAILABLE, errorMessage = raw),
        )
        readyCopy.summary.assertMessage(HeapResidueCopyKey.SUMMARY_UNAVAILABLE)
        readyCopy.scanRows.last().value.assertLiteral(raw)
    }

    @Test
    fun headerFactsShowPendingWhileLoading() {
        val rows = copyOf(HeapResidueReport.loading()).headerFacts
        assertEquals(
            listOf(
                HeapResidueCopyKey.LABEL_TRACES,
                HeapResidueCopyKey.LABEL_ARGUMENTS,
                HeapResidueCopyKey.LABEL_SNAPSHOT,
                HeapResidueCopyKey.LABEL_COVERAGE,
            ),
            rows.map { (it.label as UiText.Message).key },
        )
        rows.take(3).forEach { row ->
            row.value.assertMessage(HeapResidueCopyKey.VALUE_PENDING)
            assertEquals(support, row.status)
            assertNull(row.detail)
        }
        rows[3].value.assertMessage(HeapResidueCopyKey.VALUE_UNKNOWN)
        assertEquals(support, rows[3].status)
    }

    @Test
    fun failedHeaderFactsAreUnavailableAndDoNotShowMeasuredZeroes() {
        val rows = copyOf(HeapResidueReport.failed("probe failed")).headerFacts
        rows.take(3).forEach { row ->
            row.value.assertMessage(HeapResidueCopyKey.VALUE_UNAVAILABLE)
            assertEquals(error, row.status)
        }
        rows[3].value.assertMessage(HeapResidueCopyKey.VALUE_UNKNOWN)
        assertEquals(support, rows[3].status)
    }

    @Test
    fun unmeasuredReadyOutcomesKeepHeaderValuesUnavailable() {
        val cases = listOf(
            HeapResidueOutcome.UNSUPPORTED to support,
            HeapResidueOutcome.UNAVAILABLE to error,
            HeapResidueOutcome.NOT_EVALUATED to support,
        )
        cases.forEach { (outcome, reportStatus) ->
            val rows = copyOf(
                HeapResidueReport(HeapResidueStage.READY, outcome, bytesRead = 999, candidateCount = 7),
            ).headerFacts
            rows[0].value.assertMessage(HeapResidueCopyKey.VALUE_UNAVAILABLE)
            assertEquals(reportStatus, rows[0].status)
            rows[1].value.assertMessage(HeapResidueCopyKey.VALUE_UNAVAILABLE)
            assertEquals(support, rows[1].status)
            rows[2].value.assertMessage(HeapResidueCopyKey.VALUE_UNAVAILABLE)
            assertEquals(support, rows[2].status)
            rows[3].value.assertMessage(HeapResidueCopyKey.VALUE_UNKNOWN)
            assertEquals(support, rows[3].status)
        }
    }

    @Test
    fun collectedHeaderFactsUseTypedCountsIncludingLongBoundaries() {
        val observed = copyOf(
            HeapResidueReport(
                HeapResidueStage.READY,
                HeapResidueOutcome.OBSERVED,
                signals = listOf(signal, signal.copy(packageName = "com.second.app")),
                bytesRead = 5_000_000_000L,
                candidateCount = Int.MAX_VALUE,
            ),
        ).headerFacts
        observed[0].value.assertPlural(HeapResidueCopyKey.PLURAL_TRACES_COUNT, 2)
        assertEquals(DetectorStatus.warning(), observed[0].status)
        observed[1].value.assertPlural(HeapResidueCopyKey.PLURAL_ARGUMENTS_COUNT, Int.MAX_VALUE.toLong())
        observed[2].value.assertPlural(HeapResidueCopyKey.PLURAL_BYTES_COUNT, 5_000_000_000L)
        observed[3].value.assertMessage(HeapResidueCopyKey.VALUE_UNKNOWN)
        val negative = copyOf(HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.NOT_OBSERVED)).headerFacts
        negative[0].value.assertPlural(HeapResidueCopyKey.PLURAL_TRACES_COUNT, 0)
        negative[1].value.assertPlural(HeapResidueCopyKey.PLURAL_ARGUMENTS_COUNT, 0)
        negative[2].value.assertPlural(HeapResidueCopyKey.PLURAL_BYTES_COUNT, 0)
    }

    @Test
    fun inconclusiveHeaderKeepsInconclusiveTraceValueButStillShowsMeasurements() {
        val rows = copyOf(
            HeapResidueReport(
                HeapResidueStage.READY,
                HeapResidueOutcome.INCONCLUSIVE,
                candidateCount = 3,
                bytesRead = 2048,
            ),
        ).headerFacts
        rows[0].value.assertMessage(HeapResidueCopyKey.VALUE_INCONCLUSIVE)
        assertEquals(support, rows[0].status)
        rows[1].value.assertPlural(HeapResidueCopyKey.PLURAL_ARGUMENTS_COUNT, 3)
        rows[2].value.assertPlural(HeapResidueCopyKey.PLURAL_BYTES_COUNT, 2048)
    }

    @Test
    fun impactRowsSelectTypedValueAndKeepReportStatus() {
        val cases = listOf(
            HeapResidueReport.loading() to HeapResidueCopyKey.VALUE_HISTORICAL_COVERAGE_UNKNOWN,
            HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.OBSERVED, listOf(signal)) to
                HeapResidueCopyKey.VALUE_LOW_CONFIDENCE,
            HeapResidueReport.failed("no probe") to HeapResidueCopyKey.VALUE_HISTORICAL_COVERAGE_UNKNOWN,
            HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.NOT_OBSERVED) to
                HeapResidueCopyKey.VALUE_HISTORICAL_COVERAGE_UNKNOWN,
        )
        cases.forEach { (report, valueKey) ->
            val row = copyOf(report).impactRows.single()
            row.label.assertMessage(HeapResidueCopyKey.ROW_INTERPRETATION)
            row.value.assertMessage(valueKey)
            row.detail?.assertMessage(HeapResidueCopyKey.DETAIL_INTERPRETATION)
            assertEquals(report.toDetectorStatus(), row.status)
            assertEquals(false, row.canExportHeap)
        }
    }

    @Test
    fun methodRowsFollowStageOutcomeParsingAndExportFlags() {
        fun check(
            report: HeapResidueReport,
            capture: UiText.() -> Unit,
            matching: UiText.() -> Unit,
            captureStatus: DetectorStatus,
            matchingStatus: DetectorStatus,
            export: Boolean,
        ) {
            val rows = copyOf(report).methodRows
            assertEquals(2, rows.size)
            val (captureRow, matchingRow) = rows
            captureRow.label.assertMessage(HeapResidueCopyKey.ROW_ISOLATED_ART_HEAP_CAPTURE)
            captureRow.value.capture()
            assertEquals(captureStatus, captureRow.status)
            captureRow.detail?.assertMessage(HeapResidueCopyKey.DETAIL_ISOLATED_ART_HEAP_CAPTURE)
            assertEquals(export, captureRow.canExportHeap)
            matchingRow.label.assertMessage(HeapResidueCopyKey.ROW_STARTUP_ARGUMENT_MATCHING)
            matchingRow.value.matching()
            assertEquals(matchingStatus, matchingRow.status)
            matchingRow.detail?.assertMessage(HeapResidueCopyKey.DETAIL_STARTUP_ARGUMENT_MATCHING)
            assertEquals(false, matchingRow.canExportHeap)
        }
        check(
            HeapResidueReport.loading(),
            { assertMessage(HeapResidueCopyKey.VALUE_PENDING) },
            { assertMessage(HeapResidueCopyKey.VALUE_PENDING) },
            support, support, true,
        )
        check(
            HeapResidueReport.failed("deadline"),
            { assertMessage(HeapResidueCopyKey.VALUE_UNAVAILABLE) },
            { assertMessage(HeapResidueCopyKey.VALUE_UNAVAILABLE) },
            error, error, true,
        )
        check(
            HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.UNSUPPORTED),
            { assertMessage(HeapResidueCopyKey.VALUE_UNSUPPORTED) },
            { assertMessage(HeapResidueCopyKey.VALUE_UNSUPPORTED) },
            support, support, false,
        )
        check(
            HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.UNAVAILABLE),
            { assertMessage(HeapResidueCopyKey.VALUE_UNAVAILABLE) },
            { assertMessage(HeapResidueCopyKey.VALUE_UNAVAILABLE) },
            error, error, true,
        )
        check(
            HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.NOT_EVALUATED),
            { assertMessage(HeapResidueCopyKey.VALUE_NOT_EVALUATED) },
            { assertMessage(HeapResidueCopyKey.VALUE_NOT_EVALUATED) },
            support, support, true,
        )
        check(
            HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.INCONCLUSIVE),
            { assertMessage(HeapResidueCopyKey.VALUE_SNAPSHOT_COLLECTED) },
            { assertMessage(HeapResidueCopyKey.VALUE_INCONCLUSIVE) },
            support, support, true,
        )
        check(
            HeapResidueReport(HeapResidueStage.READY, HeapResidueOutcome.NOT_OBSERVED),
            { assertMessage(HeapResidueCopyKey.VALUE_SNAPSHOT_COLLECTED) },
            { assertPlural(HeapResidueCopyKey.PLURAL_TARGET_TRACES_COUNT, 0) },
            support, support, true,
        )
        check(
            HeapResidueReport(
                HeapResidueStage.READY,
                HeapResidueOutcome.OBSERVED,
                listOf(signal, signal.copy(packageName = "com.second.app")),
            ),
            { assertMessage(HeapResidueCopyKey.VALUE_SNAPSHOT_COLLECTED) },
            { assertPlural(HeapResidueCopyKey.PLURAL_TARGET_TRACES_COUNT, 2) },
            support, DetectorStatus.warning(), true,
        )
    }
}
