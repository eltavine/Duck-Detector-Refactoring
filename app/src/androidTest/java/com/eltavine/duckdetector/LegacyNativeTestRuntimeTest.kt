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

package com.eltavine.duckdetector

import android.content.Context
import com.eltavine.duckdetector.core.platform.HiddenSystemProperties
import kotlinx.coroutines.runBlocking
import kotlin.coroutines.Continuation
import kotlin.coroutines.intrinsics.suspendCoroutineUninterceptedOrReturn
import android.os.Process
import android.system.Os
import android.system.OsConstants
import java.io.RandomAccessFile
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.eltavine.duckdetector.features.memory.data.native.MemoryNativeBridge
import com.eltavine.duckdetector.features.nativeroot.data.probes.PtyBinderObservation
import com.eltavine.duckdetector.features.nativeroot.data.native.NativeRootNativeBridge
import java.io.File
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LegacyNativeTestRuntimeTest {
    private fun context(): Context {
        val domain = File("/proc/self/attr/current").readText().trimEnd('\u0000', '\n')
        assertTrue("uid=${Process.myUid()}", Process.myUid() >= 10000)
        assertTrue(domain, domain.startsWith("u:r:untrusted_app"))
        return InstrumentationRegistry.getInstrumentation().targetContext
    }

    @Test fun isolatedVbmetaDigestRead() = runBlocking {
        val ctx = context()
        val main = HiddenSystemProperties.read("ro.boot.vbmeta.digest").getOrNull()
        // The helper capability is not a direct dependency of the composition root.
        val type = Class.forName("com.eltavine.duckdetector.capability.helperprocess.data.IsolatedHelperProbeManager")
        val manager = type.getConstructor(Context::class.java).newInstance(ctx)
        val method = type.getMethod("readIsolatedVbmetaDigest", Continuation::class.java)
        val remote = suspendCoroutineUninterceptedOrReturn<Any> { method.invoke(manager, it) }
        val value = remote.javaClass.getMethod("getValue").invoke(remote) as? String
        val uid = remote.javaClass.getMethod("getUid").invoke(remote) as? Int
        val detail = remote.javaClass.getMethod("getDetail").invoke(remote).toString()
        Log.i("NativeTestRuntime", "VBMeta main=$main isolated=$value uid=$uid detail=$detail")
        assertTrue(detail, uid != null)
        assertTrue("Expected different process UID", uid != Process.myUid())
        assertTrue("Expected isolated property read to complete", value != null)
    }

    @Test fun memoryCollectorsReportExplicitStates() {
        context()
        val snapshot = MemoryNativeBridge().collectSnapshot(java.io.File(context().applicationInfo.sourceDir).parent.orEmpty(), android.os.Build.VERSION.SDK_INT)
        assertTrue(snapshot.available)
        for (category in listOf("SOINFO_ALLOCATOR", "VM_OPTIONS", "HWDEBUG", "NATIVE_BRIDGE")) {
            val results = snapshot.findings.filter { it.category == category }
            assertTrue("missing $category", results.isNotEmpty())
            results.forEach { Log.i("NativeTestRuntime", "${it.label}: ${it.detail}") }
        }
        if (InstrumentationRegistry.getArguments().getString("requireNativeRuntime") == "true") {
            val bridge = snapshot.findings.singleOrNull { it.label == "Android NativeBridge runtime state" }
            val options = snapshot.findings.singleOrNull { it.label == "VM options observation" }
            assertTrue("NativeBridge flags were not collected: ${snapshot.findings}", bridge != null)
            assertTrue("Runtime vector was not collected: ${snapshot.findings}",
                options?.detail?.contains("option vector count=") == true)
        }
        val antiDebug = snapshot.findings.filter { it.category == "ANTIDEBUG_MONITOR" }
        assertTrue("Continuous AntiDebug was not attempted", antiDebug.isNotEmpty())
        assertTrue("No monitor state reported", antiDebug.any {
            it.label == "Continuous AntiDebug monitor" ||
                it.label == "Continuous AntiDebug unavailable"
        })
        antiDebug.forEach { Log.i("NativeTestRuntime", "AntiDebug " + it.label + ": " + it.detail) }
        val stack = snapshot.findings.filter { it.category == "LEGACY_ZYGISK_ARGV" }
        assertTrue("Original NativeTest argv[-7] collector missing", stack.isNotEmpty())
        stack.forEach { Log.i("NativeTestRuntime", "LegacyStack ${it.label}: ${it.detail}") }
        val text = snapshot.findings.filter { it.category == "SYSTEM_TEXT" }
        Log.i("NativeTestRuntime", "System ELF auxiliary findings: ${text.size}")
        text.forEach { Log.i("NativeTestRuntime", "${it.label}: ${it.detail}") }
        if (android.os.Process.is64Bit()) assertTrue("Expected two explicit system ELF results or stronger corroboration",
            text.size + snapshot.findings.count { it.detail.contains("Full executable ELF comparison also differs.") } >= 2)
        assertTrue(text.all { it.label in setOf("System executable text differs", "System executable text unavailable", "System executable text matched") })
    }

    @Test fun keystoreOneLegacyNativeTestPathReportsState() {
        context()
        if (android.os.Build.VERSION.SDK_INT !in 23..30) return
        val type = Class.forName(
            "com.eltavine.duckdetector.features.tee.data.verification.keystore.LegacyKeystorePathProbe",
        )
        val result = type.getConstructor().newInstance().let {
            type.getMethod("inspect").invoke(it)
        }
        assertTrue("Keystore1 probe must return a distinct, typed status", result != null)
        val executed = result.javaClass.getMethod("getExecuted").invoke(result)
        assertTrue("Keystore1 should be attempted on API23-30: $result", executed == true)
        Log.i("NativeTestRuntime", "Keystore1 original chain fallback: $result")
        if (InstrumentationRegistry.getArguments().getString("requireKeystore1Hook") == "true") {
            val hook = result.javaClass.getMethod("getHookInstalled").invoke(result) == true
            val captured = result.javaClass.getMethod("getHookCaptureObserved").invoke(result) == true
            val missing = result.javaClass.getMethod("getHookLeafMissing").invoke(result) == true
            assertTrue("Keystore1 sCache hook was not installed: $result", hook)
            assertTrue("AndroidKeyStoreSpi did not call our intercepted service: $result", captured)
            assertTrue("Keystore1 leaf missing despite hook hit: $result", !missing)
        }
    }

    @Test fun binderCertificateLifecycleReportsExplicitStates() {
        context()
        val prefix = "com.eltavine.duckdetector.features.tee.data.verification.keystore."
        // Run only these two probes; a full TEE scan may provision an own-UID SOTER ASK.
        for (name in listOf("BinderChainConsistencyProbe", "BinderPatchModeProbe")) {
            val type = Class.forName(prefix + name)
            val result = type.getMethod("inspect").invoke(type.getConstructor().newInstance())
            assertTrue(result != null)
            assertTrue("Expected executed probe on this device", result.javaClass.getMethod("getExecuted").invoke(result) == true)
            Log.i("NativeTestRuntime", "$name $result")
            if (InstrumentationRegistry.getArguments().getString("requireBinderCoverage") == "true") {
                fun flag(name: String): Boolean = result.javaClass.getMethod(name).invoke(result) == true
                assertTrue("Hook not installed: $result", flag("getHookInstalled"))
                assertTrue("Generation material unavailable: $result", flag("getGenerateMaterialAvailable"))
                if (name == "BinderChainConsistencyProbe") {
                    assertTrue("Incomplete Binder comparison: $result", flag("getCoverageComplete"))
                } else {
                    assertTrue("Entry material unavailable: $result", flag("getKeyEntryMaterialAvailable"))
                }
            }
        }
    }

    @Test fun sulistReportsExplicitState() = runBlocking {
        context()
        val snapshot = NativeRootNativeBridge().collectSnapshot()
        val findings = snapshot.findings
        Log.i("NativeTestRuntime", "Netlink: ${snapshot.permissionBoundaryDetail}")
        val result = findings.first { it.label == "Procfs child atime observation" }
        Log.i("NativeTestRuntime", "Sulist ${result.value}: ${result.detail}")
        assertTrue(result.value in setOf("Below threshold", "Elevated difference", "Unavailable"))
        val timing = findings.first { it.label.startsWith("statx/fstatat ") }
        Log.i("NativeTestRuntime", "DelayedSyscall ${timing.value}: ${timing.detail}")
        assertTrue(timing.value in setOf("Below threshold", "Elevated ratio", "Unavailable", "Inconclusive", "Unsupported ABI", "Unsupported Android"))
        val apatch = findings.first { it.label == "NativeTest APatch timing" }
        Log.i("NativeTestRuntime", "LegacyAPatch ${apatch.value}: ${apatch.detail}")
        assertTrue(apatch.value in setOf("Legacy APatch threshold met", "Below threshold", "Unavailable", "Unsupported ABI"))

    }

    @Test fun appZygoteNativeOriginalBranchesExecute() {
        context()
        val library = com.eltavine.duckdetector.core.native.DuckDetectorNativeLibrary
        assertTrue("Native library unavailable: " + library.loadFailureDetail, library.isLoaded)
        val type = Class.forName(
            "com.eltavine.duckdetector.capability.selinuxpolicy.data.AppZygoteMountPermissionProbe",
        )
        val probe = type.getDeclaredConstructor().newInstance()
        val attrMethod = type.getDeclaredMethod("nativeAttrCtimeDelta").apply { isAccessible = true }
        val attr = attrMethod.invoke(probe) as LongArray
        assertTrue("Exact NativeTest coarse-clock attr probe must return three fields", attr.size == 3)
        // The sandbox may forbid this stat. Its errno must remain distinct from
        // an observed negative delta, and JNI must not crash.
        assertTrue("NativeTest attr observation must carry success or errno",
            attr[0] == 1L || attr[2] > 0L)
        val idMethod = type.getDeclaredMethod(
            "nativeOriginalMountIdMarkers", String::class.java, String::class.java,
        ).apply { isAccessible = true }
        val synthetic =
            "99 1 0:3 / /apex/com.android.art rw - tmpfs tmpfs rw\n" +
            "103 1 0:3 / /data_mirror rw - tmpfs tmpfs rw\n"
        @Suppress("UNCHECKED_CAST")
        val markers = idMethod.invoke(probe, synthetic, "") as Array<String>
        assertTrue(markers.toList().toString(), markers.any { it.contains("NativeTest bit4") })
        assertTrue(markers.toList().toString(), markers.any { it.contains("NativeTest bit16") })
        assertTrue(markers.toList().toString(), "NativeTest mount bits=20" in markers)
        val malformed = synthetic.replace("103 1", "MALFORMED 1")
        val unavailable = idMethod.invoke(probe, malformed, "")
        assertTrue("Malformed mountinfo may not imply missing IDs", unavailable == null)
        Log.i("NativeTestRuntime",
            "AppZygote native attr valid=${attr[0]} deltaNs=${attr[1]} errno=${attr[2]}; mount markers=${markers.toList()}")
    }

    @Test fun periodicAntiDebugSurvivesRepeatedScans() {
        val context = context()
        val bridge = MemoryNativeBridge()
        fun snapshot() = bridge.collectSnapshot(
            File(context.applicationInfo.sourceDir).parent.orEmpty(),
            android.os.Build.VERSION.SDK_INT,
        )
        val first = snapshot()
        assertTrue("Initial Memory snapshot unavailable", first.available)
        assertTrue(first.findings.any { it.category == "ANTIDEBUG_MONITOR" })
        // Trigger the 5s own-text and 15s child hardware periods; failed
        // native ptrace support remains an explicit state, not a crash.
        Thread.sleep(17_000)
        val second = snapshot()
        assertTrue("Repeated Memory snapshot unavailable", second.available)
        val monitor = second.findings.firstOrNull { it.label == "Continuous AntiDebug monitor" }
        assertTrue("Persistent AntiDebug monitor disappeared", monitor != null)
        assertTrue("Own-text periodic check was never attempted: " + monitor?.detail,
            monitor!!.detail.contains("self-text state=") &&
                !monitor.detail.contains("self-text state=0;"))
        assertTrue("Child-HW periodic check was never attempted: " + monitor.detail,
            !monitor.detail.contains("child-HW state=0."))
        second.findings.filter { it.category == "ANTIDEBUG_MONITOR" }.forEach {
            Log.i("NativeTestRuntime", "Periodic AntiDebug " + it.label + ": " + it.detail)
        }
    }

    @Test fun nonDumpableMemWatchRegistrationAndSelfReadControl() {
        // The process-lifetime monitor must be initialized by this test, not an
        // earlier Memory test. Run via a separate instrumentation invocation.
        assumeTrue(
            "Requires the dedicated fresh-process AntiDebug instrumentation invocation",
            InstrumentationRegistry.getArguments().getString("requireFreshAntiDebugProcess") == "true",
        )
        val ctx = context()
        fun getDumpable() = Os.prctl(OsConstants.PR_GET_DUMPABLE, 0, 0, 0, 0)
        fun setDumpable(value: Int) = Os.prctl(OsConstants.PR_SET_DUMPABLE, value.toLong(), 0, 0, 0)
        val original = getDumpable()
        assertTrue("Unexpected original dumpability $original", original in 0..1)
        val bridge = MemoryNativeBridge()
        fun snapshot() = bridge.collectSnapshot(File(ctx.applicationInfo.sourceDir).parent.orEmpty(),
            android.os.Build.VERSION.SDK_INT)
        try {
            setDumpable(0)
            val initial = snapshot()
            val monitor = initial.findings.single { it.label == "Continuous AntiDebug monitor" }
            Log.i("NativeTestRuntime", "Non-dumpable watch: " + monitor.detail)
            assertTrue(monitor.detail, monitor.detail.contains("initialized this snapshot=1"))
            assertTrue(monitor.detail, monitor.detail.contains("watch setup dumpable=0"))
            assertTrue(monitor.detail, monitor.detail.contains("build checksum state=1"))
            assertTrue(monitor.detail, monitor.detail.contains("inotify armed=1"))
            assertTrue(monitor.detail, monitor.detail.contains("historical thread-watch errors=0"))
            assertTrue(monitor.detail, monitor.detail.contains("dumpability restore errno=0"))
            assertTrue("Monitor did not restore dumpability", getDumpable() == 0)
            val type = Class.forName("com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeBridge")
            val lsposed = type.getConstructor().newInstance()
            val heap = type.getMethod("collectSnapshot").invoke(lsposed)
            Log.i("NativeTestRuntime", "LSPosed own heap control: $heap")
            assertTrue("Heap snapshot unavailable: $heap", heap.javaClass.getMethod("getHeapAvailable").invoke(heap) == true)
            assertTrue("No heap regions sampled: $heap",
                (heap.javaClass.getMethod("getHeapScannedRegions").invoke(heap) as Int) > 0)
            Thread.sleep(750)
            val afterHeap = snapshot()
            assertTrue("Heap self-read triggered mem monitor", afterHeap.findings.none { it.label == "Observed proc mem access" })
            val address = File("/proc/self/maps").useLines { lines ->
                lines.first { it.split(' ', limit = 3)[1].startsWith("r") }
                    .substringBefore('-').toLong(16)
            }
            setDumpable(1)
            try {
                RandomAccessFile("/proc/self/mem", "r").use { file ->
                    file.seek(address)
                    assertTrue("Controlled read failed", file.read() >= 0)
                }
            } finally {
                setDumpable(0)
            }
            Thread.sleep(750)
            val positive = snapshot()
            val finding = positive.findings.firstOrNull { it.label == "Observed proc mem access" }
            Log.i("NativeTestRuntime", "Controlled mem access: " + finding?.detail)
            assertTrue("IN_ACCESS positive control missing", finding != null)
            assertTrue("Dumpability changed after watch refresh", getDumpable() == 0)
        } finally {
            setDumpable(original)
        }
    }

    @Test fun runtimeWatchTracksNewAndExitedThreads() {
        val ctx = context()
        val bridge = MemoryNativeBridge()
        fun snapshot() = bridge.collectSnapshot(
            File(ctx.applicationInfo.sourceDir).parent.orEmpty(), android.os.Build.VERSION.SDK_INT,
        )
        fun monitorValue(key: String): Int = snapshot().findings
            .single { it.label == "Continuous AntiDebug monitor" }.detail
            .substringAfter("$key=").substringBefore(';').toInt()
        fun hits(): Int = snapshot().findings.firstOrNull { it.label == "Observed proc mem access" }
            ?.detail?.substringAfter("since first scan=")?.substringBefore('.')?.toInt() ?: 0
        fun await(message: String, predicate: () -> Boolean) {
            val end = android.os.SystemClock.elapsedRealtime() + 6000
            while (android.os.SystemClock.elapsedRealtime() < end) {
                if (predicate()) return
                Thread.sleep(200)
            }
            assertTrue(message, predicate())
        }
        val before = monitorValue("watches added")
        val invalidations = monitorValue("watch invalidations")
        val ready = java.util.concurrent.CountDownLatch(1)
        val release = java.util.concurrent.CountDownLatch(1)
        var tid = 0
        val thread = Thread {
            tid = Process.myTid()
            ready.countDown()
            release.await()
        }
        thread.start()
        try {
            assertTrue(ready.await(5, java.util.concurrent.TimeUnit.SECONDS))
            await("New thread was not watched") { monitorValue("watches added") > before }
            val previousHits = hits()
            val address = File("/proc/self/maps").useLines { lines ->
                lines.first { it.split(' ', limit = 3)[1].startsWith("r") }
                    .substringBefore('-').toLong(16)
            }
            val dumpable = Os.prctl(OsConstants.PR_GET_DUMPABLE, 0, 0, 0, 0)
            try {
                Os.prctl(OsConstants.PR_SET_DUMPABLE, 1, 0, 0, 0)
                RandomAccessFile("/proc/self/task/$tid/mem", "r").use {
                    it.seek(address)
                    assertTrue(it.read() >= 0)
                }
            } finally {
                Os.prctl(OsConstants.PR_SET_DUMPABLE, dumpable.toLong(), 0, 0, 0)
            }
            await("New thread mem access was not observed") { hits() > previousHits }
        } finally {
            release.countDown()
            thread.join(5000)
        }
        await("Exited thread watch was not invalidated") { monitorValue("watch invalidations") > invalidations }
    }

    @Test fun ptyBinderReportsExplicitState() {
        val result = PtyBinderObservation.run(context())
        Log.i("NativeTestRuntime", "PTY ${result.value}: ${result.detail}")
        assertTrue(result.value in setOf("Review", "Rejected", "Unavailable"))
    }

    @Test fun binderObserversReportExplicitStates() {
        val context = context()
        // Kotlin internal collectors are deliberately not part of the SDK API.
        val prefix = "com.eltavine.duckdetector.features.lsposed.data.probes."
        for (name in listOf("LegacySystemServerProbe", "LegacyBinderTimingProbe")) {
            val cls = Class.forName(prefix + name)
            val instance = cls.getField("INSTANCE").get(null)
            val result = if (name == "LegacySystemServerProbe") cls.getMethod("run", Context::class.java).invoke(instance, context)
                else cls.getMethod("run").invoke(instance)
            assertTrue(result != null)
            Log.i("NativeTestRuntime", "$name $result")
            if (name == "LegacyBinderTimingProbe" &&
                InstrumentationRegistry.getArguments().getString("requireOriginalBinderTiming") == "true"
            ) {
                val detail = result.javaClass.getMethod("getDetail").invoke(result).toString()
                assertTrue("Original 20x100 transactions incomplete: $detail",
                    detail.contains("20/20 complete rounds"))
                assertTrue("No native raw batch trace: $detail", detail.contains("JNI batches") &&
                    detail.contains("raw round ns"))
                if (InstrumentationRegistry.getArguments().getString("requireCleanBinderTiming") == "true") {
                    assertTrue("Stock control unexpectedly positive: $detail",
                        result.javaClass.getMethod("getSignals").invoke(result).let { it is List<*> && it.isEmpty() })
                }
            }
        }
    }
}
