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

package com.eltavine.duckdetector.core.ui.detector

import android.content.Context
import com.eltavine.duckdetector.core.detector.Detector
import com.eltavine.duckdetector.core.detector.DetectorAlert
import com.eltavine.duckdetector.core.detector.DetectorAlertItem
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.report.DetectorHeadline
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.core.report.ReportRow
import com.eltavine.duckdetector.core.scan.DetectorSummary
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class CardDetectorViewModelTest {

    private val dispatcher = UnconfinedTestDispatcher()
    private val observation = ReportBlock.Rows("Integrity", listOf(ReportRow("ART", "Unavailable")))
    private val cleanAudit = CardAuditResult(observation, needsReview = false)

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `shows loading until scan finishes then separates card and shared classes`() = runTest(dispatcher) {
        val batch = ScanEpoch.begin(10_000_001L)
        val scanner = GatedScanner()
        val audited = mutableListOf<Pair<List<Class<*>>, List<Class<*>>>>()
        val viewModel = CardDetectorViewModel(
            ProbeDetector(DetectorId("probe")), scanner, batch,
            auditCard = { cards, shared -> audited += cards to shared; cleanAudit },
            clockNanos = { 20_000_001L },
        )

        assertEquals(CardDetectorState(ready = false, cardModel = Card(0)), viewModel.state.value)
        assertEquals(batch.id, scanner.epochs.single().id)
        scanner.finish(4)

        assertEquals(
            listOf(
                listOf(Card::class.java) to listOf(
                    CardDetectorViewModel::class.java,
                    DetectorSummary::class.java,
                    DetectorReport::class.java,
                ),
            ),
            audited,
        )
        assertEquals(listOf("Evidence", "Integrity"), viewModel.report().blocks.map { it.title })

        viewModel.rescan()
        assertNotEquals(batch.id, scanner.epochs.last().id)
        scanner.finish(5)
        assertEquals("report 5", viewModel.report().verdict)
    }

    @Test
    fun `two cards report shared-only observations once and isolate model-only flags`() = runTest(dispatcher) {
        val batch = ScanEpoch.begin(30_000_001L)
        val sharedBlock = ReportBlock.Rows(
            "Shared runtime integrity observations",
            listOf(ReportRow("ART methods", "Review", "unexpected native modifier")),
        )
        val cleanCardBlock = ReportBlock.Rows(
            "Card integrity observations",
            listOf(ReportRow("ART methods", "No indicators observed")),
        )
        val sharedOnly = CardAudit { _, _ ->
            CardAuditResult(
                cleanCardBlock,
                needsReview = false,
                sharedReport = SharedAuditReport(sharedBlock, mapOf("ART methods" to AuditRowSeverity.REVIEW)),
                sharedNeedsReview = true,
            )
        }
        val scannerA = GatedScanner()
        val scannerB = GatedScanner()
        val cardA = CardDetectorViewModel(ProbeDetector(DetectorId("card_a")), scannerA, batch, sharedOnly)
        val cardB = CardDetectorViewModel(ProbeDetector(DetectorId("card_b")), scannerB, batch, sharedOnly)
        scannerA.finish(1)
        scannerB.finish(2)

        assertEquals(cleanCardBlock, cardA.state.value.audit?.block)
        assertEquals(cleanCardBlock, cardB.state.value.audit?.block)
        assertEquals(false, cardA.state.value.audit?.needsReview)
        assertEquals(false, cardB.state.value.audit?.needsReview)
        val mergedShared = mergeSharedAuditReports(listOfNotNull(cardA.sharedAudit(), cardB.sharedAudit()))
        assertNotNull(mergedShared)
        assertEquals(1, mergedShared?.rows?.size)

        val modelOnlyA = CardAudit { cards, _ ->
            val hit = cards.single() == Card::class.java
            CardAuditResult(
                block = ReportBlock.Rows("Card integrity observations", listOf(ReportRow("ART methods", if (hit) "Review" else "No indicators observed"))),
                needsReview = hit,
                sharedReport = null,
                sharedNeedsReview = false,
            )
        }
        val scannerC = GatedScanner()
        val scannerD = GatedScanner()
        val cardC = CardDetectorViewModel(ProbeDetector(DetectorId("card_c")), scannerC, batch, modelOnlyA)
        val cardD = CardDetectorViewModel(OtherProbeDetector(DetectorId("card_d")), scannerD, batch, modelOnlyA)
        scannerC.finish(1)
        scannerD.finish(2)
        assertEquals(true, cardC.state.value.audit?.needsReview)
        assertEquals(false, cardD.state.value.audit?.needsReview)
        assertNull(cardC.sharedAudit())
        assertNull(cardD.sharedAudit())
    }

    @Test
    fun `a rescan during an audit cannot publish the obsolete observation`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val waiting = CompletableDeferred<Unit>()
        var calls = 0
        val viewModel = CardDetectorViewModel(
            ProbeDetector(DetectorId("probe")), scanner, ScanEpoch.begin(10_000_001L),
            auditCard = { _, _ ->
                if (++calls == 1) {
                    waiting.await()
                    CardAuditResult(ReportBlock.Rows("Obsolete", emptyList()), needsReview = false)
                } else {
                    cleanAudit
                }
            },
            clockNanos = { 20_000_001L },
        )
        scanner.finish(1)
        viewModel.rescan()
        waiting.complete(Unit)
        assertEquals(CardDetectorState(ready = false, cardModel = Card(0)), viewModel.state.value)
        scanner.finish(2)
        assertEquals(cleanAudit, viewModel.state.value.audit)
    }

    @Test
    fun `dismissing dialogs hides them for the current result until the next scan`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val viewModel = CardDetectorViewModel(
            ProbeDetector(DetectorId("probe")), scanner, ScanEpoch.begin(10_000_001L),
            auditCard = { _, _ -> cleanAudit },
            clockNanos = { 20_000_001L },
        )
        assertFalse(viewModel.state.value.ready)
        scanner.finish(1)
        assertTrue(viewModel.state.value.ready)
        assertFalse(viewModel.state.value.dialogDismissed)

        viewModel.dismissDialogs()
        assertTrue(viewModel.state.value.dialogDismissed)

        viewModel.rescan()
        assertFalse(viewModel.state.value.ready)
        assertFalse(viewModel.state.value.dialogDismissed)
        scanner.finish(2)
        assertTrue(viewModel.state.value.ready)
        assertFalse(viewModel.state.value.dialogDismissed)
    }

    @Test
    fun `alert is taken from the raw report even when the card model reports no findings`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val viewModel = CardDetectorViewModel(
            AlertProbeDetector(DetectorId("alert_probe")), scanner, ScanEpoch.begin(10_000_001L),
            auditCard = { _, _ -> cleanAudit },
            clockNanos = { 20_000_001L },
        )
        assertNull(viewModel.state.value.alert)

        scanner.finish(2)
        val ready = viewModel.state.value
        assertTrue(ready.ready)
        // The described card looks clean here, as it would after a presentation-only rewrite.
        assertEquals(0, ready.cardModel.report)
        assertEquals(
            DetectorAlert(count = 2, items = listOf(DetectorAlertItem(label = "Hook evidence 2"))),
            ready.alert,
        )

        viewModel.dismissDialogs()
        assertTrue(viewModel.state.value.dialogDismissed)
        viewModel.rescan()
        assertNull(viewModel.state.value.alert)
        scanner.finish(0)
        assertNull(viewModel.state.value.alert)
    }

    private data class Card(
        val report: Int,
        override val status: DetectorStatus = DetectorStatus.info(InfoKind.SUPPORT),
    ) : DetectorHeadline {
        override val title = "Probe"
        override val verdict = "report $report"
        override val summary = "summary"
    }

    private data class OtherCard(
        val report: Int,
        override val status: DetectorStatus = DetectorStatus.info(InfoKind.SUPPORT),
    ) : DetectorHeadline {
        override val title = "Other"
        override val verdict = "other $report"
        override val summary = "summary"
    }

    private class ProbeDetector(override val id: DetectorId) : Detector<Int, Card> {
        override fun createScanner(context: Context): DetectorScanner<Int> = error("tests pass the scanner")
        override fun loadingReport(): Int = 0
        override fun describe(report: Int): Card = Card(report)
        override fun export(model: Card): DetectorReport = DetectorReport(
            model.title, model.verdict, model.status.severity, emptyList(),
            listOf(ReportBlock.Verbatim("Evidence", listOf(model.summary))),
        )
    }

    private class OtherProbeDetector(override val id: DetectorId) : Detector<Int, OtherCard> {
        override fun createScanner(context: Context): DetectorScanner<Int> = error("tests pass the scanner")
        override fun loadingReport(): Int = 0
        override fun describe(report: Int): OtherCard = OtherCard(report)
        override fun export(model: OtherCard): DetectorReport = DetectorReport(
            model.title, model.verdict, model.status.severity, emptyList(),
            listOf(ReportBlock.Verbatim("Evidence", listOf(model.summary))),
        )
    }

    private class AlertProbeDetector(override val id: DetectorId) : Detector<Int, Card> {
        override fun createScanner(context: Context): DetectorScanner<Int> = error("tests pass the scanner")
        override fun loadingReport(): Int = 0
        // Simulates a card projection that hides every finding from the presentation model.
        override fun describe(report: Int): Card = Card(0)
        override fun export(model: Card): DetectorReport = DetectorReport(
            model.title, model.verdict, model.status.severity, emptyList(),
            listOf(ReportBlock.Verbatim("Evidence", listOf(model.summary))),
        )
        override fun alert(report: Int): DetectorAlert? = if (report > 0) {
            DetectorAlert(count = report, items = listOf(DetectorAlertItem(label = "Hook evidence $report")))
        } else {
            null
        }
    }

    private class GatedScanner : DetectorScanner<Int> {
        private var pending = CompletableDeferred<Int>()
        val epochs = mutableListOf<ScanEpoch>()

        override suspend fun scan(): Int {
            epochs += ScanEpoch.current { error("Scan epoch was not provided") }
            return pending.await().also { pending = CompletableDeferred() }
        }

        fun finish(report: Int) { pending.complete(report) }
    }
}
