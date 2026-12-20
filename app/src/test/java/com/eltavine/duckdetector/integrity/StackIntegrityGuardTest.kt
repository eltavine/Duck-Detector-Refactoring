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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class StackIntegrityGuardTest {
    private val testLoader = requireNotNull(javaClass.classLoader)
    private val marker = ForeignHostClass::class.java.name

    private fun frame(name: String, method: String = "run", native: Boolean = false) =
        StackTraceElement(name, method, if (native) null else "Sample.kt", if (native) -2 else 1)

    @Test
    fun `application names resolve and platform OEM GMS or proxy frames are ignored`() {
        val frames = arrayOf(
            frame("java.lang.Thread"),
            frame("androidx.lifecycle.ViewModel"),
            frame("miui.content.pm.ExtraPackageManager"),
            frame("com.miui.whetstone.PowerKeeperPolicy"),
            frame("com.samsung.android.knox.ContainerProxy"),
            frame("com.sec.android.app.Launcher"),
            frame("com.oplus.os.OplusEnvironment"),
            frame("com.coloros.compat.ContextNative"),
            frame("com.huawei.android.os.SystemPropertiesEx"),
            frame("com.hihonor.android.os.BuildEx"),
            frame("org.chromium.base.PathUtils"),
            frame("com.google.android.gms.common.GoogleApiAvailability"),
            frame("com.google.android.webview.WebViewFactory"),
            frame("sample.\$Proxy12"),
            frame(marker),
        )
        assertEquals(
            StackAuditResult(resolved = 1),
            StackIntegrityGuard.inspectAllThreadStacks(mapOf(Thread() to frames), testLoader),
        )
    }

    @Test
    fun `a delegating loader resolves the real binary name outside its parent chain`() {
        val appLoader = object : ClassLoader(null) {
            override fun findClass(name: String): Class<*> = testLoader.loadClass(name)
        }
        val result = StackIntegrityGuard.inspectAllThreadStacks(mapOf(Thread() to arrayOf(frame(marker))), appLoader)
        assertEquals(StackAuditResult(foreign = 1), result)
    }

    @Test
    fun `background duplicates are resolved only once and missing classes remain inconclusive`() {
        var calls = 0
        val appLoader = object : ClassLoader(testLoader) {
            override fun findClass(name: String): Class<*> {
                calls++
                throw ClassNotFoundException(name)
            }
        }
        val missing = frame("sample.IsolatedFrame")
        val result = StackIntegrityGuard.inspectAllThreadStacks(
            mapOf(
                Thread("main") to arrayOf(frame(marker)),
                Thread("worker") to arrayOf(missing, missing),
                Thread("other") to arrayOf(missing),
                Thread("empty") to emptyArray(),
            ),
            appLoader,
        )
        assertEquals(1, calls)
        assertEquals(StackAuditResult(resolved = 1, unresolved = 1, emptyStacks = 1), result)
    }

    @Test
    fun `large snapshots stop resolving names and disclose truncation`() {
        val frames = Array(600) { frame("sample.Missing$it") }
        val result = StackIntegrityGuard.inspectAllThreadStacks(mapOf(Thread() to frames), testLoader)
        assertEquals(StackAuditResult(unresolved = 512, truncated = true), result)
    }

    @Test
    fun `non-system threads are inspected before known system threads reach MAX_NAMES`() {
        val appLoader = object : ClassLoader(null) {
            override fun findClass(name: String): Class<*> =
                if (name == marker) testLoader.loadClass(name) else throw ClassNotFoundException(name)
        }
        val systemFlood = Array(600) { frame("sample.Flood$it") }
        val orderedStacks = linkedMapOf(
            Thread("Binder:1234_1") to systemFlood,
            Thread("DefaultDispatcher-worker-1") to Array(50) { frame("sample.Extra$it") },
            Thread("injected-hook-thread") to arrayOf(frame(marker)),
        )
        val result = StackIntegrityGuard.inspectAllThreadStacks(orderedStacks, appLoader)
        assertEquals(1, result.foreign)
        assertTrue(result.truncated)
    }

    @Test
    fun `unexpected native frames are detected on pure Java packages and ClassLoader loadClass`() {
        val frames = arrayOf(
            frame("com.eltavine.duckdetector.core.evidence.DetectorStatus", "<init>", native = true),
            frame("com.eltavine.duckdetector.integrity.CardIntegrityAudit", "inspect", native = true),
            frame("java.lang.ClassLoader", "loadClass", native = true),
            // Legitimate native frame in an unrelated package and non-native app frame are not flagged.
            frame("java.lang.Object", "hashCode", native = true),
            frame("com.eltavine.duckdetector.core.scan.ScanCoordinator", "start", native = false),
        )
        val result = StackIntegrityGuard.inspectAllThreadStacks(mapOf(Thread() to frames), testLoader)
        assertEquals(3, result.unexpectedNativeFrames)
    }

    @Test
    fun `access denial and linkage errors do not become foreign loader evidence`() {
        val appLoader = object : ClassLoader(null) {
            override fun findClass(name: String): Class<*> {
                if (name == "sample.Denied") throw SecurityException()
                throw NoClassDefFoundError()
            }
        }
        val frames = arrayOf(frame("sample.Denied"), frame("sample.Incomplete"))
        val result = StackIntegrityGuard.inspectAllThreadStacks(mapOf(Thread() to frames), appLoader)
        assertEquals(StackAuditResult(restricted = 1, unavailable = 1), result)
    }

    private class ForeignHostClass
}
