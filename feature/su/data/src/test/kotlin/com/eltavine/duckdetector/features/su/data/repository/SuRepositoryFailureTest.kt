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

package com.eltavine.duckdetector.features.su.data.repository

import com.eltavine.duckdetector.features.su.data.native.SuNativeBridge
import com.eltavine.duckdetector.features.su.domain.SuFailureKind
import com.eltavine.duckdetector.features.su.domain.SuReport
import com.eltavine.duckdetector.features.su.domain.SuStage
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SuRepositoryFailureTest {

    @Test
    fun `scan keeps a technical exception message as raw MESSAGE evidence`() {
        val raw = "stat /system/xbin/su: EACCES（权限被拒绝）"

        val report = scanFailingWith(IllegalStateException(raw))

        assertEquals(SuStage.FAILED, report.stage)
        assertEquals(raw, report.errorMessage)
        assertEquals(SuFailureKind.MESSAGE, report.failureKind)
        assertTrue(report.methods.isEmpty())
    }

    @Test
    fun `scan keeps an exception message equal to the fallback text as raw evidence`() {
        val raw = "SU scan failed."

        val report = scanFailingWith(IllegalStateException(raw))

        assertEquals(raw, report.errorMessage)
        assertEquals(SuFailureKind.MESSAGE, report.failureKind)
    }

    @Test
    fun `scan without an exception message uses the typed fixed fallback`() {
        val report = scanFailingWith(IllegalStateException())

        assertEquals(SuStage.FAILED, report.stage)
        assertEquals("SU scan failed.", report.errorMessage)
        assertEquals(SuFailureKind.SCAN_FAILED, report.failureKind)
        assertTrue(report.methods.isEmpty())
    }

    @Test
    fun `scan keeps a blank exception message as raw MESSAGE evidence`() {
        val raw = "   "

        val report = scanFailingWith(IllegalStateException(raw))

        assertEquals(raw, report.errorMessage)
        assertEquals(SuFailureKind.MESSAGE, report.failureKind)
    }

    private fun scanFailingWith(throwable: Throwable): SuReport = runBlocking {
        SuRepository(
            nativeBridge = SuNativeBridge(),
            pathState = { throw throwable },
        ).scan()
    }
}
