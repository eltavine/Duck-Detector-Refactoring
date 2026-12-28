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

package com.eltavine.duckdetector.features.zygisk.data.fdtrap

import com.eltavine.duckdetector.features.zygisk.domain.ZygiskFdTrapDetailKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Test

class ZygiskFdTrapDetectionResultTest {

    @Test
    fun `maps clean result`() {
        val result = ZygiskFdTrapDetectionResult.fromResultCode(
            ZygiskFdTrapNativeBridge.RESULT_CLEAN,
            "descriptor survived cleanly",
        )

        assertTrue(result.available)
        assertFalse(result.detected)
        assertEquals("Clean", result.methodName)
    }

    @Test
    fun `maps ebadf and corruption variants as detected`() {
        val ebadf = ZygiskFdTrapDetectionResult.fromResultCode(
            ZygiskFdTrapNativeBridge.RESULT_EBADF,
            "closed",
        )
        val corruption = ZygiskFdTrapDetectionResult.fromResultCode(
            ZygiskFdTrapNativeBridge.RESULT_CORRUPTION,
            "mismatch",
        )
        val procfs = ZygiskFdTrapDetectionResult.fromResultCode(
            ZygiskFdTrapNativeBridge.RESULT_PROCFS_ANOMALY,
            "procfs drift",
        )

        assertTrue(ebadf.detected)
        assertTrue(corruption.detected)
        assertTrue(procfs.detected)
        assertEquals("EBADF", ebadf.methodName)
        assertEquals("Corruption", corruption.methodName)
        assertEquals("Procfs anomaly", procfs.methodName)
    }

    @Test
    fun `maps bind and native failures as unavailable support`() {
        val bindFailure = ZygiskFdTrapDetectionResult.fromResultCode(
            ZygiskFdTrapNativeBridge.RESULT_BIND_FAILED,
            "bind failed",
        )
        val nativeUnavailable = ZygiskFdTrapDetectionResult.fromResultCode(
            ZygiskFdTrapNativeBridge.RESULT_NATIVE_UNAVAILABLE,
            "native unavailable",
        )

        assertFalse(bindFailure.available)
        assertFalse(bindFailure.detected)
        assertEquals("Service bind failed", bindFailure.summary)
        assertFalse(nativeUnavailable.available)
        assertEquals("Native helper unavailable", nativeUnavailable.summary)
    }

    @Test
    fun `carries typed detail kind and parameter through every result branch without altering canonical text`() {
        val codes = listOf(
            ZygiskFdTrapNativeBridge.RESULT_CLEAN,
            ZygiskFdTrapNativeBridge.RESULT_EBADF,
            ZygiskFdTrapNativeBridge.RESULT_CORRUPTION,
            ZygiskFdTrapNativeBridge.RESULT_PROCFS_ANOMALY,
            ZygiskFdTrapNativeBridge.RESULT_BIND_FAILED,
            ZygiskFdTrapNativeBridge.RESULT_TIMEOUT,
            ZygiskFdTrapNativeBridge.RESULT_NATIVE_UNAVAILABLE,
            ZygiskFdTrapNativeBridge.RESULT_SKIPPED,
            Int.MAX_VALUE,
        )
        codes.forEach { code ->
            val result = ZygiskFdTrapDetectionResult.fromResultCode(
                resultCode = code,
                detail = "canonical detail",
                error = "raw error",
                detailKind = ZygiskFdTrapDetailKind.VERIFY_SURVIVED,
                detailParameter = "/proc/self/fd target",
            )
            assertEquals("canonical detail", result.detail)
            assertEquals("raw error", result.error)
            assertEquals(ZygiskFdTrapDetailKind.VERIFY_SURVIVED, result.detailKind)
            assertEquals("/proc/self/fd target", result.detailParameter)
        }
        val legacy = ZygiskFdTrapDetectionResult.fromResultCode(ZygiskFdTrapNativeBridge.RESULT_CLEAN, "detail")
        assertEquals(ZygiskFdTrapDetailKind.RAW, legacy.detailKind)
        assertEquals("", legacy.detailParameter)
    }

    @Test
    fun `native bridge fallback is classified with a typed kind while keeping its canonical text`() {
        val bridge = ZygiskFdTrapNativeBridge()
        assumeFalse("host loads libduckdetector", bridge.isNativeAvailable())

        val details = bridge.getTrapDetailsSnapshot()

        assertEquals("Native helper unavailable.", details.text)
        assertEquals(ZygiskFdTrapDetailKind.NATIVE_HELPER_UNAVAILABLE, details.kind)
        assertEquals("", details.parameter)
    }
}
