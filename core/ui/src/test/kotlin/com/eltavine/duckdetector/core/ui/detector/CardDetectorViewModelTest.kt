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
import com.eltavine.duckdetector.core.scan.integrity.PackedVerdict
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
    private val cleanAudit = CardAuditOutcome(observation, 0, false, false, false)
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
    fun `shows loading until scan finishes then seals claim and updates on rescan`() = runTest(dispatcher) {
        val batch = ScanEpoch.begin(10_000_001L)
        val scanner = GatedScanner()
        val sealPort = FakeSealPort()
        val audited = mutableListOf<List<Class<*>>>()
        val viewModel = CardDetectorViewModel(
            ProbeDetector(), scanner, batch,
            auditCard = { classes -> audited += classes; cleanAudit },
            sealPort = sealPort, clockNanos = { 20_000_001L },
        )

        assertEquals(CardDetectorState(ready = false, cardModel = Card(0)), viewModel.state.value)
        assertEquals(batch.id, scanner.epochs.single().id)
        scanner.finish(4)

        assertEquals(
            listOf(
                listOf(
                    Card::class.java,
                    CardDetectorViewModel::class.java,
                    DetectorSummary::class.java,
                    DetectorReport::class.java,
                ),
            ),
            audited,
        )
        assertEquals(IntegrityCheckOutcome.VERIFIED, viewModel.summary.value.integrityOutcome)
        assertEquals(listOf("Evidence", "Integrity"), viewModel.report().blocks.map { it.title })

        viewModel.rescan()
        assertNull(viewModel.state.value.claim)
        assertNotEquals(batch.id, scanner.epochs.last().id)
        assertTrue(sealPort.begunEpochs.containsAll(listOf(batch.id, scanner.epochs.last().id)))
        scanner.finish(5)
        assertEquals("report 5", viewModel.report().verdict)
    }

    @Test
    fun `detects pre-describe domain mismatch post-publish export tamper and audit review`() = runTest(dispatcher) {
        val sealPort = FakeSealPort()
        val domainScanner = GatedScanner()
        val downgradedDetector = ProbeDetector(
            describeStatus = DetectorStatus.allClear(),
            domainPacked = PackedVerdict.DANGER,
        )
        val domainVm = CardDetectorViewModel(downgradedDetector, domainScanner, ScanEpoch.begin(1L), noFindings, sealPort)
        domainScanner.finish(9)

        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, domainVm.summary.value.integrityOutcome)
        val statusMismatchBlock = domainVm.report().blocks.last() as ReportBlock.Rows
        assertEquals("Integrity verification", statusMismatchBlock.title)
        assertEquals("Status mismatch", statusMismatchBlock.rows.single().detail)

        val exportScanner = GatedScanner()
        val mutableDetector = ProbeDetector()
        val exportVm = CardDetectorViewModel(mutableDetector, exportScanner, ScanEpoch.begin(2L), noFindings, sealPort)
        exportScanner.finish(4)
        mutableDetector.overrideExportVerdict = "forged clean"
        val reportMismatchBlock = exportVm.report().blocks.last() as ReportBlock.Rows
        assertEquals("Integrity verification", reportMismatchBlock.title)
        assertEquals("Inconsistent state observed", reportMismatchBlock.rows.single().value)

        val artScanner = GatedScanner()
        val artVm = CardDetectorViewModel(ProbeDetector(), artScanner, ScanEpoch.begin(3L), CardAudit { CardAuditOutcome(observation, 1, true, false, false) })
        artScanner.finish(4)
        assertEquals(IntegrityCheckOutcome.AUDIT_REVIEW, artVm.summary.value.integrityOutcome)
        assertTrue(artVm.summary.value.auditFlagged)
    }

    @Test
    fun `a rescan during an audit cannot publish the obsolete observation`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val waiting = CompletableDeferred<Unit>()
        var calls = 0
        val viewModel = CardDetectorViewModel(
            ProbeDetector(), scanner, ScanEpoch.begin(10_000_001L),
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
        scanner.finish(2)
        assertEquals(cleanAudit, viewModel.state.value.audit)
        assertNotNull(viewModel.state.value.claim)
    }

    private data class Card(
        val report: Int,
        override val status: DetectorStatus = DetectorStatus.info(InfoKind.SUPPORT),
    ) : DetectorHeadline {
        override val title = "Probe"
        override val verdict = "report $report"
        override val summary = "summary"
    }

    private class ProbeDetector(
        private val describeStatus: DetectorStatus = DetectorStatus.info(InfoKind.SUPPORT),
        private val domainPacked: Int = PackedVerdict.UNSPECIFIED,
    ) : Detector<Int, Card> {
        override val id = DetectorId("probe")
        var overrideExportVerdict: String? = null

        override fun createScanner(context: Context): DetectorScanner<Int> = error("tests pass the scanner")
        override fun loadingReport(): Int = 0
        override fun describe(report: Int): Card = Card(report, if (report == 0) DetectorStatus.info(InfoKind.SUPPORT) else describeStatus)
        override fun export(model: Card): DetectorReport = DetectorReport(
            model.title, overrideExportVerdict ?: model.verdict, model.status.severity, emptyList(),
            listOf(ReportBlock.Verbatim("Evidence", listOf(model.summary))),
        )
        override fun packedDomainVerdict(report: Int): Int = if (report == 0) PackedVerdict.INFO_SUPPORT else domainPacked
    }

    private class FakeSealPort : VerdictSealPort {
        override val isAvailable: Boolean = true
        val begunEpochs = mutableListOf<Long>()
        private val key = byteArrayOf(7, 8, 9, 10)

        override fun beginEpoch(epochId: Long) { begunEpochs += epochId }
        override fun sign(payload: ByteArray): ByteArray = hmac(payload)
        override fun verify(payload: ByteArray, tag: ByteArray): Boolean = MessageDigest.isEqual(hmac(payload), tag)
        override fun reconcileNative(detectorKey: String, epochId: Long, claimedPackedVerdict: Int): Int = VerdictSealPort.NATIVE_OK

        private fun hmac(payload: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(payload)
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
