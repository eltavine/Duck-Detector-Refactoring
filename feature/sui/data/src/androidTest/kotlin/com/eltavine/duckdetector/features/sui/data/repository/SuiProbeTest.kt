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

import android.os.Process
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SuiProbeTest {
    @Test
    fun ordinaryAppRuntimeEvidence(): Unit = runBlocking {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        assertTrue(Process.myUid() >= 10000)
        assertTrue(Process.myUid() % 100000 < 90000)
        // The standalone library test APK does not package the SDK's libmain.so.
        // The actual native service is covered by the host detector smoke test.
        val signals = SuiProbes.collect(instrumentation.targetContext) {
            SuiSignal("Native isolated Sui mounts", "Standalone test APK", SuiSignalState.UNSUPPORTED)
        }
        assertTrue(signals.size >= 28 - 7)
        val retired = setOf(
            "sui_private_dir", "sui_module_dir", "sui_marker", "activity_manager",
            "Sui processes (procfs)", "Random shell directory (parent listing)",
            "Normal random shell directory (DEX/ELF)", "Normal random shell directory (own process)",
        )
        assertTrue(signals.none { it.label.removePrefix("Isolated: ") in retired })
        assertTrue(signals.none {
            it.label.removePrefix("Isolated: ").startsWith("/data/local/tmp/")
        })
        assertTrue(signals.any { it.label == "Isolated Sui Binder" })
        assertTrue(signals.any { it.label == "Isolated legacy Shizuku broadcast" })
        assertTrue(signals.any { it.label == "/data/system/sui/sui.apk" })
        assertTrue(signals.any { it.label == "Isolated: /data/system/sui/sui.apk" })
        val isolatedUids = signals.filter { it.label.startsWith("Isolated") }
            .mapNotNull { Regex("^uid=(\\d+);").find(it.detail)?.groupValues?.get(1) }.toSet()
        // One binding per scan; completed child observations share one real UID.
        assertEquals(1, isolatedUids.size)
        assertTrue(signals.any { it.label == "Isolated: File descriptors" })
        assertTrue(signals.none { it.label == "Isolated passive coverage" })
        assertEquals(SuiSignalGroup.BINDER, signals.single { it.label == "Isolated Sui Binder" }.group)
        assertEquals(SuiSignalGroup.PROCESS, signals.single { it.label == "Isolated: File descriptors" }.group)
        assertEquals(SuiSignalGroup.FILES, signals.single { it.label == "Isolated: /data/system/sui/sui.apk" }.group)
        assertEquals(SuiSignalGroup.TIMING, signals.single { it.label == "Sui original Binder timing" }.group)
        assertEquals(SuiSignalGroup.TIMING, signals.single { it.label == OriginalSuiTimingProbe.LABEL }.group)

        signals.forEach { Log.i("SuiTest", it.toString()) }
        val args = InstrumentationRegistry.getArguments()
        args.getString("expectedDirect")?.let { expected ->
            assertEquals(expected, signals[0].state.name)
        }
        args.getString("expectedLegacy")?.let { expected ->
            assertEquals(expected, signals[1].state.name)
        }
        args.getString("expectedRaw")?.let { expected ->
            assertEquals(expected, signals.single { it.label == "Legacy raw Binder" }.state.name)
        }
        args.getString("expectedIsolatedDirect")?.let { expected ->
            assertEquals(expected, signals.single { it.label == "Isolated Sui Binder" }.state.name)
        }
        args.getString("expectedIsolatedFramework")?.let { expected ->
            assertEquals(expected, signals.single { it.label == "Isolated legacy Shizuku broadcast" }.state.name)
        }
        args.getString("expectedIsolatedRaw")?.let { expected ->
            assertEquals(expected, signals.single { it.label == "Isolated legacy raw Binder" }.state.name)
        }

    }

    @Test
    fun descriptorAndMountAttribution() {
        assertEquals(
            SuiSignalState.DETECTED,
            SuiProbes.descriptorResult(SuiSignalLabel.Raw("direct"), "moe.shizuku.server.IShizukuService").state,
        )
        assertEquals(
            SuiSignalState.UNAVAILABLE,
            SuiProbes.descriptorResult(SuiSignalLabel.Raw("direct"), "android.app.IActivityManager").state,
        )
        assertTrue(SuiProbes.isSuiMount(
            "41 20 8:1 /adb/modules/zygisk-sui/bin/adbd_wrapper /apex/com.android.adbd/bin/adbd ro - ext4 /dev/block/dm-1 rw",
        ))
        assertTrue(!SuiProbes.isSuiMount(
            "41 20 8:1 /adb/modules/zygisk-sui-other/bin/adbd_wrapper /apex/com.android.adbd/bin/adbd ro - ext4 /dev/block/dm-1 rw",
        ))
        assertTrue(!SuiProbes.isSuiMount("41 20 8:1 / /apex/com.android.adbd/bin/adbd_real ro - ext4 /dev/block/dm-1 rw"))
        assertTrue(!SuiProbes.isSuiMount("garbage /adb/modules/zygisk-sui"))
        assertTrue(!SuiArtifactProbes.isSpecificPath("/data/local/tmp/sui_shell_0123456789abcdef/sui.dex"))
        assertTrue(!SuiArtifactProbes.isSpecificPath("/data/local/tmp/sui_shell_other/sui.dex"))
        assertTrue(!SuiArtifactProbes.isSpecificPath("/data/adb/modules/zygisk-sui-other"))
        assertTrue(!SuiArtifactProbes.isSpecificPath("a log mentions /data/adb/modules/zygisk-sui"))
    }
    @Test
    fun similarFileNameDoesNotCreatePassiveArtifact() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val file = java.io.File.createTempFile("libsui_adbd_preload.so.bak", ".fixture", context.cacheDir)
        val baselineFd = ExtendedCollector.ownFdLinks()
        val baselineMaps = ExtendedCollector.ownMaps()
        try {
            java.io.RandomAccessFile(file, "rw").use { handle ->
                handle.setLength(4096)
                val mapped = handle.channel.map(java.nio.channels.FileChannel.MapMode.READ_WRITE, 0, 4096)
                mapped.put(0, 1.toByte())
                val fd = ExtendedCollector.ownFdLinks()
                val maps = ExtendedCollector.ownMaps()
                assertTrue(!fd.evidence.contains(file.name))
                assertTrue(!maps.evidence.contains(file.name))
                if (baselineFd.verdict != Verdict.CONFIRMED) assertTrue(fd.verdict != Verdict.CONFIRMED)
                if (baselineMaps.verdict != Verdict.CONFIRMED) assertTrue(maps.verdict != Verdict.CONFIRMED)
                assertEquals(1.toByte(), mapped.get(0))
            }
        } finally {
            file.delete()
        }
    }

}
