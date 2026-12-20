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

package com.eltavine.duckdetector.core.scan.integrity

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.DetectorId
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.ScanEpoch
import com.eltavine.duckdetector.core.report.DetectorReport
import com.eltavine.duckdetector.core.scan.DetectorSummary
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VerdictCanaryAndDomainMismatchTest {

    private val hmacPort = FakeHmacSealPort(key = byteArrayOf(9, 8, 7, 6, 5, 4, 3, 2))

    @Test
    fun `detector status constructor canary passes cleanly and flags mismatch when broken`() {
        assertTrue(VerdictConsistencyVerifier.isDetectorStatusConstructorConsistent())

        val epoch = ScanEpoch.begin(1_100L)
        val report = DetectorReport("Probe", "Clean", DetectionSeverity.ALL_CLEAR, emptyList(), emptyList())
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "alpha",
            epoch = epoch,
            status = DetectorStatus.allClear(),
            exportedReport = report,
            sealPort = hmacPort,
        )
        val cleanSummary = DetectorSummary(
            id = DetectorId("alpha"),
            title = "Alpha",
            status = DetectorStatus.allClear(),
            headline = "Clean",
            summary = "summary",
            ready = true,
            claim = claim,
        )

        assertEquals(
            IntegrityCheckOutcome.MISMATCH_STATUS,
            VerdictConsistencyVerifier.verifySummary(cleanSummary, hmacPort, statusCanary = { false }),
        )
        assertEquals(
            IntegrityCheckOutcome.MISMATCH_STATUS,
            VerdictConsistencyVerifier.verifyExport(claim, report, hmacPort, statusCanary = { false }),
        )

        val emptyOverview = VerdictConsistencyVerifier.evaluateOverview(
            summaries = emptyList(),
            sealPort = hmacPort,
            statusCanary = { false },
        )
        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, emptyOverview.outcome)
        assertTrue(emptyOverview.hasTamperEvidence)
        assertEquals(listOf("detector_status_contract"), emptyOverview.flaggedDetectorKeys)

        val populatedOverview = VerdictConsistencyVerifier.evaluateOverview(
            summaries = listOf(cleanSummary),
            sealPort = hmacPort,
            statusCanary = { false },
        )
        assertEquals(IntegrityCheckOutcome.MISMATCH_STATUS, populatedOverview.outcome)
        assertTrue(populatedOverview.hasTamperEvidence)
        assertTrue(populatedOverview.flaggedDetectorKeys.contains("detector_status_contract"))
    }

    @Test
    fun `expected domain verdict catches pre-describe downgrade in both summary and export`() {
        val epoch = ScanEpoch.begin(1_200L)
        val tamperedReport = DetectorReport("Probe", "Clean", DetectionSeverity.ALL_CLEAR, emptyList(), emptyList())
        val claim = VerdictConsistencyVerifier.sealAndBuildClaim(
            detectorKey = "alpha",
            epoch = epoch,
            status = DetectorStatus.allClear(),
            exportedReport = tamperedReport,
            sealPort = hmacPort,
            expectedPackedVerdict = PackedVerdict.DANGER,
        )
        val downgradedSummary = DetectorSummary(
            id = DetectorId("alpha"),
            title = "Alpha",
            status = DetectorStatus.allClear(),
            headline = "Clean",
            summary = "summary",
            ready = true,
            claim = claim,
        )

        assertEquals(PackedVerdict.DANGER, claim.packedVerdict)
        assertEquals(
            IntegrityCheckOutcome.MISMATCH_STATUS,
            VerdictConsistencyVerifier.verifySummary(downgradedSummary, hmacPort),
        )
        assertEquals(
            IntegrityCheckOutcome.MISMATCH_STATUS,
            VerdictConsistencyVerifier.verifyExport(claim, tamperedReport, hmacPort),
        )
    }

    private class FakeHmacSealPort(private val key: ByteArray) : VerdictSealPort {
        override val isAvailable: Boolean = true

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
}
