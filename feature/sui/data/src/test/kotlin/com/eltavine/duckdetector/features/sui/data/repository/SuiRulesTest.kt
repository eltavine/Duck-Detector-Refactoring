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

import org.junit.Assert.*
import org.junit.Test

class SuiRulesTest {
    private fun sample(errno: Int, prefix: String = "-") =
        PathSample(errno, errno, errno, 0, 0, 0, prefix)
    private fun present(prefix: String = "504b0304") =
        PathSample(0, 0, 0, 0x81a4, 0, 7382848, prefix)

    @Test fun nativeWireFormat() {
        val x = PathSample.parse("0|0|0|100644|0|7382848|504b0304")
        assertEquals(0x81a4, x.mode)
        assertEquals(7382848, x.size)
        assertEquals("504b0304", x.first4)
    }

    @Test fun legacyStatIsConfirmedEvenWithoutOpen() {
        val rule = SuiRules.fixedPaths.first { it.id == "legacy_apk" }
        assertEquals(Verdict.CONFIRMED, SuiRules.classifyPath(rule,
            PathSample(0, 0, 13, 0x81a4, 0, 1, "-"), sample(2)).verdict)
    }

    @Test fun legacyApkAndDexAreBothCovered() {
        assertTrue(SuiRules.fixedPaths.any { it.path == "/data/system/sui/sui.apk" })
        assertTrue(SuiRules.fixedPaths.any { it.path == "/data/system/sui/sui.dex" })
    }

    @Test fun allFixedPathsHaveNegativeControls() {
        assertEquals(6, SuiRules.fixedPaths.size)
        assertTrue(SuiRules.fixedPaths.all { it.control.contains("__sui_probe_control__") })
        assertEquals(SuiRules.fixedPaths.size, SuiRules.fixedPaths.map { it.id }.toSet().size)
    }

    @Test fun deniedIsNotEvidence() {
        val rule = SuiRules.fixedPaths.first()
        assertEquals(Verdict.BLOCKED_AT_GATE,
            SuiRules.classifyPath(rule, sample(13), sample(13)).verdict)
        assertEquals(Verdict.BLOCKED_AT_GATE,
            SuiRules.classifyPath(rule, sample(1), sample(13)).verdict)
    }

    @Test fun absentIsNotEvidence() {
        val rule = SuiRules.fixedPaths.first()
        assertEquals(Verdict.NOT_OBSERVED,
            SuiRules.classifyPath(rule, sample(2), sample(2)).verdict)
        assertEquals(Verdict.NOT_OBSERVED,
            SuiRules.classifyPath(rule, sample(20), sample(2)).verdict)
    }

    @Test fun unknownErrnoIsInconclusive() {
        val rule = SuiRules.fixedPaths.first()
        assertEquals(Verdict.INCONCLUSIVE,
            SuiRules.classifyPath(rule, sample(5), sample(2)).verdict)
    }

    @Test fun wrapperAloneIsNonSpecific() {
        val rule = SuiRules.fixedPaths.first { it.id == "adb_wrapper" }
        assertEquals(Verdict.NON_SPECIFIC,
            SuiRules.classifyPath(rule, present(), sample(2)).verdict)
    }

    @Test fun fixedPathsExcludeShellDirectories() {
        assertTrue(SuiRules.fixedPaths.none { it.path.startsWith("/data/local/tmp/") })
        assertTrue(SuiRules.fixedPaths.none { it.path.startsWith("/data/adb/") })
        assertTrue(SuiRules.fixedPaths.any { it.id == "legacy_apk" })
        assertTrue(SuiRules.fixedPaths.any { it.id == "adb_sui_preload64" })
    }

    @Test fun binderHiddenIsNotPositive() {
        assertEquals(Verdict.NOT_OBSERVED, SuiRules.classifyBinder(false, false, null).verdict)
        assertEquals(Verdict.BLOCKED_AT_GATE, SuiRules.classifyBinder(null, null, "hidden API").verdict)
        assertEquals(Verdict.CONFIRMED, SuiRules.classifyBinder(true, true, null).verdict)
        assertEquals(Verdict.INCONCLUSIVE, SuiRules.classifyBinder(true, false, null).verdict)
    }

    @Test fun mountRequiresSuiSpecificMarker() {
        assertFalse(SuiRules.isSpecificMount("12 3 0:1 / /apex/com.android.adbd/bin rw - tmpfs tmpfs rw"))
        assertFalse(SuiRules.isSpecificMount("12 3 0:1 / /data/adb/modules/zygisk_vector rw - ext4 x rw"))
        assertFalse(SuiRules.isSpecificMount("12 3 0:1 / /vendor/sui rw - ext4 x rw"))
        assertTrue(SuiRules.isSpecificMount("12 3 0:1 /data/adb/modules/zygisk-sui/bin /apex/com.android.adbd/bin rw - ext4 x rw"))
        assertFalse(SuiRules.isSpecificMount("Zygisk+Sui+ADB: /apex/com.android.adbd/bin/adbd [ext4; root=/adb/modules/zygisk-sui/bin/adbd_wrapper; source=/dev/block/dm-6]"))
        assertTrue(SuiRules.isSpecificMount("12 3 0:1 / /apex/com.android.adbd/lib64/libsui_adbd_preload.so rw - ext4 x rw"))
    }

    @Test fun mountFieldAttributionRejectsOptionsAndUnverifiedShell() {
        val preload = "/apex/com.android.adbd/lib64/libsui_adbd_preload.so"
        assertTrue(SuiRules.isSpecificMount("12 3 0:1 / $preload rw - ext4 x rw"))
        assertFalse(SuiRules.isSpecificMount("12 3 0:1 / $preload.bak rw - ext4 x rw"))
        assertFalse(SuiRules.isSpecificMount("12 3 0:1 / /fixture rw - ext4 x rw,comment=$preload"))
        assertFalse(SuiRules.isSpecificMount("12 3 0:1 / /data/local/tmp/sui_shell_0123456789abcdef rw - ext4 x rw"))
        assertTrue(SuiRules.mountsPaths("x $preload ext4 rw 0 0").any(SuiRules::isSpecificPath))
        assertFalse(SuiRules.mountsPaths("x /fixture ext4 rw,comment=$preload 0 0").any(SuiRules::isSpecificPath))
        assertEquals("/data/example space", SuiRules.mountInfoPaths("12 3 0:1 / /data/example\\040space rw - ext4 x rw")[1])
    }

}
