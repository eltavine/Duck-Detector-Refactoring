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

package com.eltavine.duckdetector.features.memory.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class MemoryReportFailureTest {

    @Test
    fun `failed report defaults to unclassified message and keeps canonical fields`() {
        val report = MemoryReport.failed("native bridge failed")

        assertEquals(MemoryFailureKind.MESSAGE, report.failureKind)
        assertNull(report.failureDetail)
        assertEquals("native bridge failed", report.errorMessage)
        assertEquals(MemoryStage.FAILED, report.stage)
        assertFalse(report.nativeAvailable)
        assertFalse(report.jumpScanAvailable)
    }

    @Test
    fun `typed failure carries kind and technical detail next to the canonical message`() {
        val report = MemoryReport.failed(
            message = "Native memory snapshot was unavailable: timeout",
            failureKind = MemoryFailureKind.NATIVE_SNAPSHOT_UNAVAILABLE,
            failureDetail = "timeout",
        )

        assertEquals(MemoryFailureKind.NATIVE_SNAPSHOT_UNAVAILABLE, report.failureKind)
        assertEquals("timeout", report.failureDetail)
        assertEquals("Native memory snapshot was unavailable: timeout", report.errorMessage)
    }

    @Test
    fun `scan failure may omit the canonical message while retaining its typed kind`() {
        val report = MemoryReport.failed(null, MemoryFailureKind.SCAN_FAILED)

        assertEquals(MemoryFailureKind.SCAN_FAILED, report.failureKind)
        assertNull(report.errorMessage)
        assertNull(report.failureDetail)
        assertEquals(MemoryStage.FAILED, report.stage)
    }

    @Test
    fun `loading report keeps unclassified defaults`() {
        val report = MemoryReport.loading()

        assertEquals(MemoryFailureKind.MESSAGE, report.failureKind)
        assertNull(report.failureDetail)
        assertNull(report.errorMessage)
    }
}
