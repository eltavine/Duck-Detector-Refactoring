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
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class CardDetectorViewModelIntegrityTest {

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
    fun `pre-describe domain verdict catches tampered all-clear card model in summary and report`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val sealPort = FakeSealPort()
        val viewModel = CardDetectorViewModel(
            DowngradedDescribeDetector, scanner, ScanEpoch.begin(10_000_001L), noFindings, sealPort = sealPort,
        )
        scanner.finish(9)

        assertEquals(PackedVerdict.DANGER, viewModel.summary.value.claim?.packedVerdict)
        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, viewModel.summary.value.integrityOutcome)
        val exported = viewModel.report()
        val integrityBlock = exported.blocks.last() as ReportBlock.Rows
        assertEquals("Integrity verification", integrityBlock.title)
        assertEquals("Inconsistent state observed", integrityBlock.rows.single().value)
        assertEquals("Status mismatch", integrityBlock.rows.single().detail)
    }

    @Test
    fun `summary marks audit review without being masked by unavailable seal port`() = runTest(dispatcher) {
        val scanner = GatedScanner()
        val flagged = CardAuditOutcome(observation, 1, true, false, false)
        val viewModel = CardDetectorViewModel(
            MutableProbeDetector(), scanner, ScanEpoch.begin(10_000_001L), CardAudit { flagged },
        )
        scanner.finish(4)

        assertEquals(IntegrityCheckOutcome.AUDIT_REVIEW, viewModel.summary.value.integrityOutcome)
        assertEquals(true, viewModel.summary.value.auditFlagged)
        assertEquals(false, viewModel.summary.value.stackMismatch)
    }

    private data class Card(
        val report: Int,
        override val status: DetectorStatus = DetectorStatus.info(InfoKind.SUPPORT),
    ) : DetectorHeadline {
        override val title = "Probe"
        override val verdict = "report $report"
        override val summary = "summary"
    }

    private object DowngradedDescribeDetector : Detector<Int, Card> {
        override val id = DetectorId("probe")

        override fun createScanner(context: Context): DetectorScanner<Int> = error("tests pass the scanner")

        override fun loadingReport(): Int = 0

        override fun describe(report: Int): Card = Card(report, DetectorStatus.allClear())

        override fun export(model: Card): DetectorReport = DetectorReport(
            model.title, model.verdict, model.status.severity, emptyList(),
            listOf(ReportBlock.Verbatim("Evidence", listOf(model.summary))),
        )

        override fun packedDomainVerdict(report: Int): Int =
            if (report == 0) PackedVerdict.INFO_SUPPORT else PackedVerdict.DANGER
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
        private val key = byteArrayOf(7, 8, 9, 10)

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

    private class GatedScanner : DetectorScanner<Int> {
        private var pending = CompletableDeferred<Int>()

        override suspend fun scan(): Int = pending.await().also { pending = CompletableDeferred() }

        fun finish(report: Int) {
            pending.complete(report)
        }
    }
}
