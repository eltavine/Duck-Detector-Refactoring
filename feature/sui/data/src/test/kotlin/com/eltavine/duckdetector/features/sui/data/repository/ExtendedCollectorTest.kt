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

package com.eltavine.duckdetector.features.sui.data.repository

import java.io.IOException
import kotlin.coroutines.cancellation.CancellationException
import org.junit.Assert.*
import org.junit.Test

class ExtendedCollectorTest {
    @Test fun moduleMountsAndMappingsAreSpecific() {
        assertTrue(ExtendedCollector.isSpecificRuntimePath(
            "/data/adb/modules/zygisk-sui/lib/libadbd_preload.so"))
        assertTrue(ExtendedCollector.isSpecificRuntimePath(
            "/adb/modules/zygisk-sui/bin/adbd_wrapper"))
        assertTrue(ExtendedCollector.isSpecificRuntimePath(
            "/data/system/sui/sui.apk"))
        assertFalse(ExtendedCollector.isSpecificRuntimePath(
            "/data/local/tmp/sui_shell_0123456789abcdef/sui.dex"))
    }

    @Test fun genericZygiskAndOurProbeAreNotSuiEvidence() {
        assertFalse(ExtendedCollector.isSpecificRuntimePath(
            "/data/adb/modules/zygisk_vector/bin/dex2oat64"))
        assertFalse(ExtendedCollector.isSpecificRuntimePath(
            "/data/app/com.example/lib/arm64/libsuipathprobe.so"))
        assertFalse(ExtendedCollector.isSpecificRuntimePath(
            "u:r:untrusted_app:s0:c123,c456"))
        assertFalse(ExtendedCollector.isSpecificRuntimePath(
            "/system/bin/adbd"))
        assertFalse(ExtendedCollector.isSpecificRuntimePath(
            "com.example.sui"))
    }

    @Test fun pathFieldsRejectSimilarNamesAndEmbeddedMentions() {
        val preload = "/apex/com.android.adbd/lib64/libsui_adbd_preload.so"
        assertTrue(ExtendedCollector.isSpecificRuntimePath(preload))
        assertTrue(ExtendedCollector.isSpecificRuntimePath("$preload (deleted)"))
        for (path in listOf("$preload.bak", "/data/user/0/example/cache/libsui_adbd_preload.so",
            "/data/local/tmp/sui_shell_fake/sui.dex", "/data/adb/modules/zygisk-sui-other/a",
            "/data/user/0/example/data/adb/modules/zygisk-sui/a", "/DATA/system/sui/sui.apk")) {
            assertFalse(path, ExtendedCollector.isSpecificRuntimePath(path))
        }
        val fields = "1000-2000 r--p 00000000 00:01 123 "
        assertEquals(preload, ExtendedCollector.mapsPath(fields + preload))
        assertFalse(ExtendedCollector.isSpecificRuntimePath(ExtendedCollector.mapsPath(fields + "$preload.bak")!!))
        assertNull(ExtendedCollector.mapsPath("log " + preload))
        val partial = ExtendedCollector.BoundedText(fields + preload, 80, true)
        assertTrue(ExtendedCollector.completeLines(partial).isEmpty())
    }

    @Test fun boundedReadUsesBytesAndDistinguishesExactLimitFromTruncation() {
        val encoded = "中文".toByteArray(Charsets.UTF_8)
        val exact = ExtendedCollector.readBounded(encoded.inputStream(), encoded.size)
        assertEquals("中文", exact.text)
        assertEquals(6, exact.bytes)
        assertFalse(exact.truncated)
        val truncated = ExtendedCollector.readBounded((encoded + byteArrayOf(65)).inputStream(), encoded.size)
        assertEquals("中文", truncated.text)
        assertEquals(6, truncated.bytes)
        assertTrue(truncated.truncated)
    }

    @Test fun fdCoverageDistinguishesVanishedFromDeniedAndTruncated() {
        assertTrue(ExtendedCollector.fdCoverage(100, 100, 99, 1))
        assertFalse(ExtendedCollector.fdCoverage(100, 100, 1, 0))
        assertFalse(ExtendedCollector.fdCoverage(100, 100, 0, 100))
        assertFalse(ExtendedCollector.fdCoverage(600, 512, 512, 0))
        assertFalse(ExtendedCollector.fdCoverage(100, 100, 98, 1))
    }

    @Test fun recoverableFailuresRemainDiagnostic() {
        val failures = listOf(IOException("read failed"), SecurityException("denied"), UnsatisfiedLinkError("missing"))
        for (failure in failures) {
            val result = ExtendedCollector.withRecoverableFailure(onFailure = { it }) { throw failure }
            assertSame(failure, result)
        }
    }

    @Test fun cancellationAndFatalErrorsPropagate() {
        val failures = listOf(CancellationException("cancelled"), AssertionError("bug"), OutOfMemoryError("fixture"))
        for (failure in failures) {
            try {
                ExtendedCollector.withRecoverableFailure(onFailure = { fail("Unexpected recovery") }) {
                    throw failure
                }
                fail("Expected propagation")
            } catch (actual: Throwable) {
                assertSame(failure, actual)
            }
        }
    }

}
