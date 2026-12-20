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
import com.eltavine.duckdetector.core.scan.integrity.CardAuditOutcome
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.core.scan.integrity.VerdictClaim
import com.eltavine.duckdetector.core.scan.integrity.VerdictConsistencyVerifier
import com.eltavine.duckdetector.core.scan.integrity.VerdictSealPort
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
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
    private val cleanAudit = CardAuditOutcome(
        reportBlock = observation,
        artFlags = 0,
        hasArtObservation = false,
        hasStackMismatch = false,
        hasStackInconclusive = false,
    )
    private val noFindings = CardAudit { cleanAudit }

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `shows the loading card until the first scan finishes`() = runTest(dispatcher) {
        val epoch = ScanEpoch.begin(10_000_001L)
        val scanner = GatedScanner()
        val viewModel = CardDetectorViewModel(ProbeDetector, scanner, epoch, noFindings)

        assertEquals(CardDetectorState(ready = false, cardModel = Card(0)), viewModel.state.value)
        assertEquals(summary(verdict = "report 0", ready = false), viewModel.summary.value)

        scanner.finish(7)

        val state = viewModel.state.value
        assertEquals(true, state.ready)
        assertEquals(Card(7), state.cardModel)
        assertEquals(cleanAudit, state.audit)
        assertNotNull(state.claim)
        assertEquals(
            summary(
                verdict = "report 7",
                ready = true,
                claim = state.claim,
                integrityOutcome = IntegrityCheckOutcome.UNAVAILABLE,
            ),
            viewModel.summary.value,
        )
    }

    @Test
    fun `a rescan shows the loading card again and then publishes the new report`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val viewModel = CardDetectorViewModel(
            ProbeDetector, scanner, ScanEpoch.begin(10_000_001L), noFindings, clockNanos = { 20_000_001L },
        )
        scanner.finish(1)

        viewModel.rescan()
        assertEquals(CardDetectorState(ready = false, cardModel = Card(0)), viewModel.state.value)

        scanner.finish(2)
        val state = viewModel.state.value
        assertEquals(true, state.ready)
        assertEquals(Card(2), state.cardModel)
        assertEquals(cleanAudit, state.audit)
        assertNotNull(state.claim)
        assertEquals(2, scanner.scans)
    }

    @Test
    fun `initial dashboard cards use the shared epoch and a rescan does not reuse it`() = runTest(dispatcher) {
        val batch = ScanEpoch.begin(12_345_678L)
        val firstScanner = GatedScanner()
        val secondScanner = GatedScanner()
        val sealPort = FakeSealPort()
        val first = CardDetectorViewModel(
            ProbeDetector, firstScanner, batch, noFindings, sealPort = sealPort, clockNanos = { 20_000_001L },
        )
        val second = CardDetectorViewModel(
            ProbeDetector, secondScanner, batch, noFindings, sealPort = sealPort,
        )

        assertEquals(batch.id, firstScanner.epochs.single().id)
        assertEquals(batch.id, secondScanner.epochs.single().id)
        firstScanner.finish(1)
        secondScanner.finish(2)
        first.rescan()
        assertEquals(2, firstScanner.epochs.size)
        val secondEpoch = firstScanner.epochs.last().id
        assertNotEquals(batch.id, secondEpoch)
        assertTrue(sealPort.begunEpochs.contains(batch.id))
        assertTrue(sealPort.begunEpochs.contains(secondEpoch))
        assertEquals(1, secondScanner.epochs.size)
        firstScanner.finish(3)
    }

    @Test
    fun `factory forwards the card audit and seal port and audits card and viewmodel classes`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val sealPort = FakeSealPort()
        val audited = mutableListOf<List<Class<*>>>()
        val factory = CardDetectorViewModel.factory(
            detector = ProbeDetector,
            initialScan = ScanEpoch.begin(10_000_001L),
            auditCard = { classes ->
                audited += classes
                cleanAudit
            },
            sealPort = sealPort,
            createScanner = { scanner },
        )
        val viewModel = factory.create(CardDetectorViewModel::class.java)

        assertEquals(0, audited.size)
        scanner.finish(4)
        assertEquals(listOf(listOf(Card::class.java, CardDetectorViewModel::class.java)), audited)
        assertEquals(cleanAudit, viewModel.state.value.audit)
        assertEquals(IntegrityCheckOutcome.VERIFIED, viewModel.summary.value.integrityOutcome)
    }

    @Test
    fun `export appends the current audit without changing the detector verdict`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val viewModel = CardDetectorViewModel(
            ProbeDetector, scanner, ScanEpoch.begin(10_000_001L), noFindings, clockNanos = { 20_000_001L },
        )
        scanner.finish(4)
        val report = viewModel.report()
        assertEquals("report 4", report.verdict)
        assertEquals(Card(4).status.severity, report.severity)
        assertEquals(listOf("Evidence", "Integrity"), report.blocks.map { it.title })
        assertEquals(observation, report.blocks.last())
        viewModel.rescan()
        assertEquals(listOf("Evidence"), viewModel.report().blocks.map { it.title })
        scanner.finish(5)
        assertEquals("report 5", viewModel.report().verdict)
    }

    @Test
    fun `export detects post-publication report tampering and appends integrity verification block`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val sealPort = FakeSealPort()
        val mutableDetector = MutableProbeDetector()
        val viewModel = CardDetectorViewModel(
            mutableDetector, scanner, ScanEpoch.begin(10_000_001L), noFindings, sealPort = sealPort,
        )
        scanner.finish(4)
        assertEquals(IntegrityCheckOutcome.VERIFIED, viewModel.summary.value.integrityOutcome)
        assertEquals(listOf("Evidence", "Integrity"), viewModel.report().blocks.map { it.title })

        mutableDetector.overrideExportVerdict = "forged clean"
        val tampered = viewModel.report()
        val integrityBlock = tampered.blocks.last() as ReportBlock.Rows
        assertEquals("Integrity verification", integrityBlock.title)
        assertEquals("Inconsistent state observed", integrityBlock.rows.single().value)
    }

    @Test
    fun `summary marks audit review without being masked by unavailable seal port`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val flagged = CardAuditOutcome(
            reportBlock = observation,
            artFlags = 1,
            hasArtObservation = true,
            hasStackMismatch = false,
            hasStackInconclusive = false,
        )
        val viewModel = CardDetectorViewModel(
            ProbeDetector, scanner, ScanEpoch.begin(10_000_001L), CardAudit { flagged },
        )
        scanner.finish(4)

        assertEquals(IntegrityCheckOutcome.AUDIT_REVIEW, viewModel.summary.value.integrityOutcome)
        assertEquals(true, viewModel.summary.value.auditFlagged)
        assertEquals(false, viewModel.summary.value.stackMismatch)
    }

    @Test
    fun `a rescan during an audit cannot publish the obsolete observation`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val waiting = CompletableDeferred<Unit>()
        var calls = 0
        val viewModel = CardDetectorViewModel(
            ProbeDetector, scanner, ScanEpoch.begin(10_000_001L),
            auditCard = {
                if (++calls == 1) {
                    waiting.await()
                    CardAuditOutcome(ReportBlock.Rows("Obsolete", emptyList()), 0, false, false, false)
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
        assertNull(viewModel.state.value.claim)
        scanner.finish(2)
        assertEquals(true, viewModel.state.value.ready)
        assertEquals(Card(2), viewModel.state.value.cardModel)
        assertEquals(cleanAudit, viewModel.state.value.audit)
        assertNotNull(viewModel.state.value.claim)
    }

    private fun summary(
        verdict: String,
        ready: Boolean,
        claim: VerdictClaim? = null,
        integrityOutcome: IntegrityCheckOutcome = IntegrityCheckOutcome.NOT_EVALUATED,
    ) = DetectorSummary(
        id = DetectorId("probe"),
        title = "Probe",
        status = DetectorStatus.info(InfoKind.SUPPORT),
        headline = verdict,
        summary = "summary",
        ready = ready,
        claim = claim,
        integrityOutcome = integrityOutcome,
    )

    private data class Card(val report: Int) : DetectorHeadline {
        override val title = "Probe"
        override val status = DetectorStatus.info(InfoKind.SUPPORT)
        override val verdict = "report $report"
        override val summary = "summary"
    }

    private object ProbeDetector : Detector<Int, Card> {
        override val id = DetectorId("probe")

        override fun createScanner(context: Context): DetectorScanner<Int> = error("tests pass the scanner")

        override fun loadingReport(): Int = 0

        override fun describe(report: Int): Card = Card(report)

        override fun export(model: Card): DetectorReport = DetectorReport(
            model.title, model.verdict, model.status.severity, emptyList(),
            listOf(ReportBlock.Verbatim("Evidence", listOf(model.summary))),
        )
    }

    private class MutableProbeDetector : Detector<Int, Card> {
        override val id = DetectorId("probe")
        var overrideExportVerdict: String? = null

        override fun createScanner(context: Context): DetectorScanner<Int> = error("tests pass the scanner")

        override fun loadingReport(): Int = 0

        override fun describe(report: Int): Card = Card(report)

        override fun export(model: Card): DetectorReport = DetectorReport(
            model.title,
            overrideExportVerdict ?: model.verdict,
            model.status.severity,
            emptyList(),
            listOf(ReportBlock.Verbatim("Evidence", listOf(model.summary))),
        )
    }

    private class FakeSealPort : VerdictSealPort {
        override val isAvailable: Boolean = true
        val begunEpochs = mutableListOf<Long>()
        private val key = byteArrayOf(7, 8, 9, 10)

        override fun beginEpoch(epochId: Long) {
            begunEpochs += epochId
        }

        override fun sign(payload: ByteArray): ByteArray = hmac(payload)

        override fun verify(payload: ByteArray, tag: ByteArray): Boolean =
            MessageDigest.isEqual(hmac(payload), tag)

        override fun reconcileNative(detectorKey: String, epochId: Long, claimedPackedVerdict: Int): Int =
            VerdictSealPort.NATIVE_OK

        private fun hmac(payload: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(payload)
        }
    }

    /** A scanner whose scans finish only when the test says so. */
    private class GatedScanner : DetectorScanner<Int> {
        private var pending = CompletableDeferred<Int>()
        var scans = 0
        val epochs = mutableListOf<ScanEpoch>()

        override suspend fun scan(): Int {
            scans++
            epochs += ScanEpoch.current { error("Scan epoch was not provided") }
            return pending.await().also { pending = CompletableDeferred() }
        }

        fun finish(report: Int) {
            pending.complete(report)
        }
    }
}
