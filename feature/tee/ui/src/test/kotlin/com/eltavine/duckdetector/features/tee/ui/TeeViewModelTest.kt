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

package com.eltavine.duckdetector.features.tee.ui

import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.core.detector.DetectorScanner
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.report.ReportBlock
import com.eltavine.duckdetector.core.report.ReportRow
import com.eltavine.duckdetector.core.scan.DetectorSummary
import com.eltavine.duckdetector.core.scan.integrity.CardAuditOutcome
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.core.scan.integrity.PackedVerdict
import com.eltavine.duckdetector.core.scan.integrity.VerdictSealPort
import com.eltavine.duckdetector.core.ui.detector.CardAudit
import com.eltavine.duckdetector.features.tee.domain.TeeReport
import com.eltavine.duckdetector.features.tee.domain.TeeScanStage
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.presentation.TeeCardModelMapper
import com.eltavine.duckdetector.features.tee.presentation.model.TeeCardModel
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class TeeViewModelTest {

    private val dispatcher = UnconfinedTestDispatcher()
    private val auditBlock = ReportBlock.Rows("Card integrity observations", listOf(ReportRow("ART", "Clean")))
    private val cleanAudit = CardAuditOutcome(auditBlock, 0, false, false, false)

    @Before
    fun setUp() { Dispatchers.setMain(dispatcher) }

    @After
    fun tearDown() { Dispatchers.resetMain() }

    @Test
    fun `tee scan installs epoch audits classes preserves claim across expand and appends audit block`() = runTest(dispatcher) {
        val initialEpoch = ScanEpoch.begin(10_000_000L)
        val scanner = GatedTeeScanner()
        val audited = mutableListOf<List<Class<*>>>()
        val viewModel = TeeViewModel(
            repository = scanner, initialScan = initialEpoch,
            auditCard = CardAudit { classes -> audited += classes; cleanAudit },
            sealPort = FakeSealPort(), clockNanos = { 20_000_000L },
        )

        assertEquals(initialEpoch.id, scanner.epochs.single().id)
        scanner.finish(sampleTeeReport(TeeVerdict.CONSISTENT))
        assertEquals(
            listOf(
                listOf(
                    TeeCardModel::class.java,
                    TeeViewModel::class.java,
                    DetectorSummary::class.java,
                    DetectorReport::class.java,
                ),
            ),
            audited,
        )
        assertEquals(IntegrityCheckOutcome.VERIFIED, viewModel.summary.value.integrityOutcome)
        val originalClaim = viewModel.summary.value.claim

        viewModel.onExpandedChange(true)
        assertEquals(originalClaim, viewModel.summary.value.claim)
        val exported = viewModel.exportReport()
        assertEquals(auditBlock, exported.blocks.last())
        assertTrue(exported.blocks.none { it.title == "Integrity verification" })

        viewModel.rescan()
        assertNotEquals(initialEpoch.id, scanner.epochs.last().id)
        scanner.finish(sampleTeeReport(TeeVerdict.TAMPERED))
        assertEquals(IntegrityCheckOutcome.VERIFIED, viewModel.summary.value.integrityOutcome)
    }

    @Test
    fun `tee pre-describe domain verdict catches tampered all-clear card model in summary and export`() = runTest(dispatcher) {
        val scanner = GatedTeeScanner()
        val realMapper = TeeCardModelMapper()
        val viewModel = TeeViewModel(
            repository = scanner, initialScan = ScanEpoch.begin(50_000_000L),
            auditCard = CardAudit { cleanAudit }, sealPort = FakeSealPort(), clockNanos = { 60_000_000L },
            mapCard = { report, expanded ->
                val mapped = realMapper.map(report, expanded)
                if (report.stage == TeeScanStage.READY) mapped.copy(status = DetectorStatus.allClear()) else mapped
            },
        )
        scanner.finish(sampleTeeReport(TeeVerdict.TAMPERED))

        assertEquals(PackedVerdict.DANGER, viewModel.summary.value.claim?.packedVerdict)
        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, viewModel.summary.value.integrityOutcome)
        val mismatchBlock = viewModel.exportReport().blocks.last() as ReportBlock.Rows
        assertEquals("Integrity verification", mismatchBlock.title)
        assertEquals("Status mismatch", mismatchBlock.rows.single().detail)
    }

    private fun sampleTeeReport(verdict: TeeVerdict) = TeeReport(
        stage = TeeScanStage.READY, verdict = verdict, tier = TeeTier.TEE, headline = "TEE $verdict",
        summary = "summary", collapsedSummary = "summary", trustRoot = TeeTrustRoot.GOOGLE, trustSummary = "trust",
        tamperScore = 0, evidenceCount = 0, signals = emptyList(), sections = emptyList(), certificates = emptyList(),
    )

    private class FakeSealPort : VerdictSealPort {
        override val isAvailable: Boolean = true
        private val key = byteArrayOf(3, 5, 7, 11)
        override fun sign(payload: ByteArray): ByteArray = hmac(payload)
        override fun verify(payload: ByteArray, tag: ByteArray): Boolean = MessageDigest.isEqual(hmac(payload), tag)
        override fun reconcileNative(detectorKey: String, epochId: Long, claimedPackedVerdict: Int): Int = VerdictSealPort.NATIVE_OK
        private fun hmac(payload: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(payload)
    }

    private class GatedTeeScanner : DetectorScanner<TeeReport> {
        private var pending = CompletableDeferred<TeeReport>()
        val epochs = mutableListOf<ScanEpoch>()
        override suspend fun scan(): TeeReport {
            epochs += ScanEpoch.current { error("Scan epoch was not provided") }
            return pending.await().also { pending = CompletableDeferred() }
        }
        fun finish(report: TeeReport) { pending.complete(report) }
    }
}
