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
import com.eltavine.duckdetector.features.heapresidue.domain.*
import com.eltavine.duckdetector.features.heapresidue.presentation.copy.HeapResidueCopyKey
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueCardCopy
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueDetailRowCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HeapResidueCopyKeyReachabilityTest {
    private val sampleSignal = HeapResidueSignal(
        "com.example.app",
        setOf(HeapResidueArgument.PACKAGE_NAME, HeapResidueArgument.NICE_NAME),
    )
    private val richReport = HeapResidueReport(
        stage = HeapResidueStage.READY,
        outcome = HeapResidueOutcome.OBSERVED,
        signals = listOf(sampleSignal),
        bytesRead = 2048,
        candidateCount = 3,
        captureAgeMillis = 12,
        dumpDurationMillis = 34,
        gcCountBefore = 2,
        retention = HeapResidueRetention.SAVED,
        probeFailure = HeapResidueProbeFailure.TIMEOUT,
        errorMessage = "raw error",
        release = HeapResidueRelease.AUDITED,
    )

    private fun representativeReports(): List<HeapResidueReport> {
        val reports = mutableListOf(
            HeapResidueReport.loading(),
            HeapResidueReport.failed("raw failure"),
            HeapResidueReport.captureTimedOut(),
            HeapResidueReport(
                stage = HeapResidueStage.FAILED,
                outcome = HeapResidueOutcome.UNAVAILABLE,
                errorMessage = null,
            ),
            richReport,
            richReport.copy(outcome = HeapResidueOutcome.NOT_OBSERVED, signals = emptyList()),
        )
        HeapResidueOutcome.entries
            .filter { it != HeapResidueOutcome.OBSERVED && it != HeapResidueOutcome.NOT_OBSERVED }
            .forEach { reports += richReport.copy(outcome = it) }
        HeapResidueRelease.entries.forEach { reports += richReport.copy(release = it) }
        HeapResidueRetention.entries.forEach { reports += richReport.copy(retention = it) }
        HeapResidueProbeFailure.entries.forEach { reports += richReport.copy(probeFailure = it) }
        reports += HeapResidueReport(
            HeapResidueStage.READY,
            HeapResidueOutcome.NOT_OBSERVED,
            bytesRead = 0,
            candidateCount = 0,
            captureAgeMillis = 0,
            dumpDurationMillis = 0,
            gcCountBefore = 0,
        )
        return reports
    }

    private fun UiText.copyKeys(): List<HeapResidueCopyKey> = when (this) {
        is UiText.Message -> listOf(key as HeapResidueCopyKey)
        is UiText.Plural -> listOf(key as HeapResidueCopyKey)
        is UiText.Literal -> emptyList()
    }

    private fun HeapResidueDetailRowCopy.texts(): List<UiText> = listOfNotNull(label, value, detail)

    private fun HeapResidueCardCopy.texts(): List<UiText> =
        listOf(title, subtitle, verdict, summary) +
            headerFacts.flatMap { listOf(it.label, it.value) } +
            signalRows.flatMap { it.texts() } +
            scanRows.flatMap { it.texts() } +
            impactRows.flatMap { it.texts() } +
            methodRows.flatMap { it.texts() } +
            listOf(sections.signals, sections.impact, sections.methods, sections.scan)

    private fun HeapResidueCardCopy.fixedTexts(): List<UiText> =
        listOf(title, subtitle, verdict) +
            headerFacts.flatMap { listOf(it.label, it.value) } +
            signalRows.flatMap { listOf(it.value) + listOfNotNull(it.detail) } +
            scanRows.flatMap { row ->
                val rawProbeDetail = (row.label as? UiText.Message)?.key == HeapResidueCopyKey.ROW_PROBE_DETAIL &&
                    row.value is UiText.Literal
                (if (rawProbeDetail) listOf(row.label) else listOf(row.label, row.value)) + listOfNotNull(row.detail)
            } +
            impactRows.flatMap { it.texts() } +
            methodRows.flatMap { it.texts() } +
            listOf(sections.signals, sections.impact, sections.methods, sections.scan)

    @Test
    fun everyDeclaredCopyKeyIsReachableFromSomeMapperOutput() {
        val mapper = HeapResidueCardCopyMapper()
        val reachable = representativeReports()
            .flatMap { report -> mapper.map(report).texts() }
            .flatMap { it.copyKeys() }
            .toSet()
        val missing = HeapResidueCopyKey.entries.toSet() - reachable
        assertTrue("Unreachable HeapResidueCopyKey entries: $missing", missing.isEmpty())
        assertEquals(HeapResidueCopyKey.entries.toSet(), reachable)
    }

    @Test
    fun everyFixedSentenceIsATypedMessageOrPluralAndRawSlotsStayLiteral() {
        val mapper = HeapResidueCardCopyMapper()
        representativeReports().forEach { report ->
            val copy = mapper.map(report)
            copy.fixedTexts().forEach { text ->
                assertTrue("Unexpected text type: $text", text !is UiText.Literal)
                assertEquals(1, text.copyKeys().size)
            }
            copy.signalRows.forEachIndexed { index, row ->
                row.label.assertLiteral(report.signals[index].packageName)
            }
            val rawError = report.errorMessage
            val typedTimeout = report.stage == HeapResidueStage.FAILED &&
                report.failureKind == HeapResidueFailureKind.CAPTURE_TIMEOUT
            if (typedTimeout) {
                copy.summary.assertMessage(HeapResidueCopyKey.FAILURE_CAPTURE_TIMEOUT)
            } else if (report.stage == HeapResidueStage.FAILED && rawError != null) {
                copy.summary.assertLiteral(rawError)
            } else {
                assertTrue("Only a failed report summary may be raw", copy.summary !is UiText.Literal)
                assertEquals(1, copy.summary.copyKeys().size)
            }
            if (report.errorMessage != null) {
                if (typedTimeout) {
                    copy.scanRows.last().value.assertMessage(HeapResidueCopyKey.FAILURE_CAPTURE_TIMEOUT)
                } else {
                    copy.scanRows.last().value.assertLiteral(rawError!!)
                }
            }
        }
    }
}
