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

package com.eltavine.duckdetector.features.memory.data.repository

import com.eltavine.duckdetector.core.native.NativeCollectionOutcome
import com.eltavine.duckdetector.core.native.NativeCollectionStatus
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeSnapshot
import com.eltavine.duckdetector.features.memory.domain.MemoryFailureKind
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class MemoryRepositoryFailureTest {
    private val repository = MemoryRepository()

    @Test
    fun `null scan exception message maps to typed scan failure with canonical text`() {
        val report = repository.scanFailure(RuntimeException())

        assertEquals(MemoryFailureKind.SCAN_FAILED, report.failureKind)
        assertEquals("Memory scan failed.", report.errorMessage)
        assertNull(report.failureDetail)
        assertEquals(MemoryStage.FAILED, report.stage)
        assertFalse(report.nativeAvailable)
        assertFalse(report.jumpScanAvailable)
    }

    @Test
    fun `technical scan exception message stays verbatim and unclassified`() {
        val raw = "UnsatisfiedLinkError: libduckdetector.so unavailable — 原始错误"
        val report = repository.scanFailure(RuntimeException(raw))

        assertEquals(MemoryFailureKind.MESSAGE, report.failureKind)
        assertEquals(raw, report.errorMessage)
        assertNull(report.failureDetail)
    }

    @Test
    fun `empty scan exception message is preserved as an unclassified literal`() {
        val report = repository.scanFailure(RuntimeException(""))

        assertEquals(MemoryFailureKind.MESSAGE, report.failureKind)
        assertEquals("", report.errorMessage)
    }

    @Test
    fun `unavailable native snapshot maps canonical explanation and typed detail`() {
        val cases = listOf(
            NativeCollectionStatus(NativeCollectionOutcome.LIBRARY_UNAVAILABLE) to
                "Native memory snapshot was unavailable.",
            NativeCollectionStatus(NativeCollectionOutcome.BRIDGE_FAILED, "JNI_ERR") to
                "Native memory snapshot was unavailable: JNI_ERR",
            NativeCollectionStatus(NativeCollectionOutcome.PAYLOAD_REJECTED, "   ") to
                "Native memory snapshot was unavailable.",
        )
        for ((status, expectedMessage) in cases) {
            val report = repository.nativeUnavailableReport(MemoryNativeSnapshot(collection = status))

            assertEquals(MemoryFailureKind.NATIVE_SNAPSHOT_UNAVAILABLE, report.failureKind)
            assertEquals(expectedMessage, report.errorMessage)
            assertEquals(status.detail.takeIf { it.isNotBlank() }, report.failureDetail)
            assertEquals(MemoryStage.FAILED, report.stage)
            assertFalse(report.nativeAvailable)
        }
    }
}
