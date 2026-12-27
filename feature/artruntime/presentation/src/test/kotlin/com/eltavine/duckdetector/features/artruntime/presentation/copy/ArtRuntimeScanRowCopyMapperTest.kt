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

package com.eltavine.duckdetector.features.artruntime.presentation.copy

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeReport
import com.eltavine.duckdetector.features.artruntime.presentation.model.ArtRuntimeRowIcon
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ArtRuntimeScanRowCopyMapperTest {
    private val mapper = ArtRuntimeRowCopyMapper()

    @Test
    fun `non-ready stages emit no scan rows`() {
        assertTrue(mapper.scanRows(ArtRuntimeReport.loading()).isEmpty())
        assertTrue(mapper.scanRows(ArtRuntimeReport.failed("probe failure")).isEmpty())
    }

    @Test
    fun `clean report maps debuggable flag, audited ratio, and total tasks`() {
        val rows = mapper.scanRows(cleanReport())
        assertEquals(3, rows.size)

        val debuggable = rows[0]
        assertMessage(debuggable.label, ArtRuntimeCopyKey.ROW_SCAN_DEBUGGABLE_LABEL)
        assertMessage(debuggable.value, ArtRuntimeCopyKey.VALUE_RELEASE)
        assertStatus(debuggable.status, DetectorStatus.allClear())
        assertNull(debuggable.icon)
        assertNull(debuggable.detail)

        val methods = rows[1]
        assertMessage(methods.label, ArtRuntimeCopyKey.ROW_SCAN_METHODS_LABEL)
        assertMessage(methods.value, ArtRuntimeCopyKey.VALUE_METHOD_RATIO, counted(5), counted(5))
        assertStatus(methods.status, DetectorStatus.allClear())
        assertEquals(ArtRuntimeRowIcon.METHOD_FLAG, methods.icon)

        val threads = rows[2]
        assertMessage(threads.label, ArtRuntimeCopyKey.PROBE_TASK_THREADS)
        assertMessage(threads.value, ArtRuntimeCopyKey.VALUE_COUNT, counted(5))
        assertStatus(threads.status, DetectorStatus.allClear())
        assertEquals(ArtRuntimeRowIcon.THREADS, threads.icon)
    }

    @Test
    fun `debuggable and incomplete method audits report support instead of clean`() {
        val report = cleanReport().copy(
            isAppDebuggable = true,
            expectedMethodCount = 5,
            auditedMethodCount = 4,
            failedMethodCount = 1,
            // Native flags do not change the scan row's audited count.
            nativeFlaggedMethodCount = 1,
        )
        val rows = mapper.scanRows(report)

        assertMessage(rows[0].value, ArtRuntimeCopyKey.VALUE_DEBUGGABLE)
        assertStatus(rows[0].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertMessage(rows[1].value, ArtRuntimeCopyKey.VALUE_METHOD_RATIO, counted(4), counted(5))
        assertStatus(rows[1].status, DetectorStatus.info(InfoKind.SUPPORT))
    }

    @Test
    fun `method ratio clamps its denominator to the audited count`() {
        val rows = mapper.scanRows(cleanReport().copy(auditedMethodCount = 6, expectedMethodCount = 4))
        assertMessage(rows[1].value, ArtRuntimeCopyKey.VALUE_METHOD_RATIO, counted(6), counted(6))
        assertStatus(rows[1].status, DetectorStatus.info(InfoKind.SUPPORT))
    }

    @Test
    fun `thread scan row distinguishes unreadable, empty, partial, and complete audits`() {
        val unavailable = listOf(
            cleanReport().copy(taskListReadable = false, totalTaskCount = 8),
            cleanReport().copy(taskListReadable = true, totalTaskCount = 0),
        )
        for (report in unavailable) {
            val row = mapper.scanRows(report)[2]
            assertMessage(row.value, ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE)
            assertStatus(row.status, DetectorStatus.info(InfoKind.SUPPORT))
        }

        val partial = mapper.scanRows(
            cleanReport().copy(totalTaskCount = 6, unreadableTaskCount = 2),
        )[2]
        assertMessage(
            partial.value,
            ArtRuntimeCopyKey.VALUE_THREADS_WITH_UNREADABLE,
            counted(6),
            counted(2),
        )
        assertStatus(partial.status, DetectorStatus.info(InfoKind.SUPPORT))

        val complete = mapper.scanRows(cleanReport().copy(totalTaskCount = 6))[2]
        assertMessage(complete.value, ArtRuntimeCopyKey.VALUE_COUNT, counted(6))
        assertStatus(complete.status, DetectorStatus.allClear())
    }
}
