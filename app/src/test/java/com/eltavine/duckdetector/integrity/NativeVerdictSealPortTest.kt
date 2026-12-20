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

package com.eltavine.duckdetector.integrity

import com.eltavine.duckdetector.core.native.NativeLibraryHandle
import com.eltavine.duckdetector.core.scan.integrity.ConsistencyReport
import com.eltavine.duckdetector.core.scan.integrity.IntegrityCheckOutcome
import com.eltavine.duckdetector.core.scan.integrity.PackedVerdict
import com.eltavine.duckdetector.core.scan.integrity.VerdictSealPort
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class NativeVerdictSealPortTest {

    private val unloadedLibrary = object : NativeLibraryHandle {
        override val isLoaded: Boolean = false
        override val loadFailureDetail: String = "native library unavailable on host JVM"
    }

    @Test
    fun `unloaded native library degrades safely across all VerdictSealPort operations`() {
        val port = NativeVerdictSealPort(library = unloadedLibrary)
        assertFalse(port.isAvailable)
        port.beginEpoch(epochId = 7L)
        assertNull(port.sign(byteArrayOf(1, 2, 3, 4)))
        assertNull(port.verify(byteArrayOf(1, 2, 3, 4), ByteArray(32)))
        assertEquals(
            VerdictSealPort.NATIVE_UNAVAILABLE,
            port.reconcileNative("opaque_detector", epochId = 7L, claimedPackedVerdict = PackedVerdict.ALL_CLEAR),
        )
        assertNull(
            port.renderSealPixels(
                epochId = 7L,
                integrity = ConsistencyReport.notEvaluated(),
                isDarkTheme = true,
                width = 160,
                height = 30,
            ),
        )
        val input = "sample report\n".toByteArray(Charsets.UTF_8)
        assertArrayEquals(
            input,
            port.appendExportEnvelope(input, epochId = 7L, integrity = ConsistencyReport.notEvaluated()),
        )
    }

    @Test
    fun `seal state mapping matches native witness_seal_render constants`() {
        val verified = ConsistencyReport(
            outcome = IntegrityCheckOutcome.VERIFIED,
            flaggedDetectorKeys = emptyList(),
            artAuditFlaggedCount = 0,
            stackMismatchCount = 0,
            nativeDowngradeCount = 0,
            unavailableCount = 0,
            verifiedCount = 3,
        )
        assertEquals(
            NativeVerdictSealPort.SealRenderParams(NativeVerdictSealPort.SEAL_STATE_OK, 0),
            NativeVerdictSealPort.sealParamsFor(verified),
        )

        val auditReview = ConsistencyReport(
            outcome = IntegrityCheckOutcome.AUDIT_REVIEW,
            flaggedDetectorKeys = listOf("d1"),
            artAuditFlaggedCount = 1,
            stackMismatchCount = 0,
            nativeDowngradeCount = 0,
            unavailableCount = 0,
            verifiedCount = 2,
        )
        assertEquals(
            NativeVerdictSealPort.SealRenderParams(NativeVerdictSealPort.SEAL_STATE_WARNING, 0),
            NativeVerdictSealPort.sealParamsFor(auditReview),
        )

        val mismatch = ConsistencyReport(
            outcome = IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR,
            flaggedDetectorKeys = listOf("d1", "d2"),
            artAuditFlaggedCount = 0,
            stackMismatchCount = 0,
            nativeDowngradeCount = 2,
            unavailableCount = 0,
            verifiedCount = 1,
        )
        assertEquals(
            NativeVerdictSealPort.SealRenderParams(NativeVerdictSealPort.SEAL_STATE_MISMATCH, 2),
            NativeVerdictSealPort.sealParamsFor(mismatch),
        )

        assertEquals(
            NativeVerdictSealPort.SealRenderParams(NativeVerdictSealPort.SEAL_STATE_UNAVAILABLE, 0),
            NativeVerdictSealPort.sealParamsFor(ConsistencyReport.notEvaluated()),
        )

        assertEquals(
            NativeVerdictSealPort.SealRenderParams(
                NativeVerdictSealPort.SEAL_STATE_OK or NativeVerdictSealPort.SEAL_THEME_DARK_BIT,
                0,
            ),
            NativeVerdictSealPort.sealParamsFor(verified, isDarkTheme = true),
        )
        assertEquals(
            NativeVerdictSealPort.SealRenderParams(
                NativeVerdictSealPort.SEAL_STATE_MISMATCH or NativeVerdictSealPort.SEAL_THEME_DARK_BIT,
                2,
            ),
            NativeVerdictSealPort.sealParamsFor(mismatch, isDarkTheme = true),
        )
    }
}
