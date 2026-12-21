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

    private val unloaded = object : NativeLibraryHandle {
        override val isLoaded: Boolean = false
        override val loadFailureDetail: String = "unavailable on host JVM"
    }

    @Test
    fun `unloaded native library degrades safely and leaves export untouched`() {
        val port = NativeVerdictSealPort(library = unloaded)
        assertFalse(port.isAvailable)
        port.beginEpoch(7L)
        assertNull(port.sign(byteArrayOf(1, 2)))
        assertNull(port.verify(byteArrayOf(1, 2), ByteArray(32)))
        assertEquals(VerdictSealPort.NATIVE_UNAVAILABLE, port.reconcileNative("k", 7L, PackedVerdict.ALL_CLEAR))
        assertNull(port.renderSealPixels(7L, ConsistencyReport.notEvaluated(), isDarkTheme = true, width = 160, height = 30))
        val report = "sample\n".toByteArray(Charsets.UTF_8)
        assertArrayEquals(report, port.appendExportEnvelope(report, 7L, ConsistencyReport.notEvaluated()))
    }

    @Test
    fun `seal state and dark-theme bit map cleanly to native constants`() {
        val verified = ConsistencyReport(IntegrityCheckOutcome.VERIFIED, emptyList(), 0, 0, 0, 0, 3)
        val review = ConsistencyReport(IntegrityCheckOutcome.AUDIT_REVIEW, listOf("d1"), 1, 0, 0, 0, 2)
        val mismatch = ConsistencyReport(IntegrityCheckOutcome.MISMATCH_NATIVE_FLOOR, listOf("d1", "d2"), 0, 0, 2, 0, 1)

        assertEquals(NativeVerdictSealPort.SealRenderParams(0, 0), NativeVerdictSealPort.sealParamsFor(verified))
        assertEquals(NativeVerdictSealPort.SealRenderParams(1, 0), NativeVerdictSealPort.sealParamsFor(review))
        assertEquals(NativeVerdictSealPort.SealRenderParams(2, 2), NativeVerdictSealPort.sealParamsFor(mismatch))
        assertEquals(NativeVerdictSealPort.SealRenderParams(3, 0), NativeVerdictSealPort.sealParamsFor(ConsistencyReport.notEvaluated()))
        assertEquals(
            NativeVerdictSealPort.SealRenderParams(2 or NativeVerdictSealPort.SEAL_THEME_DARK_BIT, 2),
            NativeVerdictSealPort.sealParamsFor(mismatch, isDarkTheme = true),
        )
    }
}
