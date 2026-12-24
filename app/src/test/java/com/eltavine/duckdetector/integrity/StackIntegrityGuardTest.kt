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
    fun `application names resolve while platform OEM GMS and proxy frames are ignored`() {
        val frames = arrayOf(
            frame("java.lang.Thread"),
            frame("androidx.lifecycle.ViewModel"),
            frame("miui.content.pm.ExtraPackageManager"),
            frame("com.samsung.android.knox.ContainerProxy"),
            frame("com.oplus.os.OplusEnvironment"),
            frame("com.huawei.android.os.SystemPropertiesEx"),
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
    fun `deduplication empty stacks and non-system thread priority before truncation`() {
        var calls = 0
        val appLoader = object : ClassLoader(null) {
            override fun findClass(name: String): Class<*> {
                if (name == marker) return testLoader.loadClass(name)
                calls++
                throw ClassNotFoundException(name)
            }
        }
        val missing = frame("sample.IsolatedFrame")
        val dedup = StackIntegrityGuard.inspectAllThreadStacks(
            mapOf(
                Thread("worker") to arrayOf(missing, missing),
                Thread("other") to arrayOf(missing),
                Thread("empty") to emptyArray(),
            ),
            appLoader,
        )
        assertEquals(1, calls)
        assertEquals(StackAuditResult(unresolved = 1, emptyStacks = 1), dedup)

        val prioritized = StackIntegrityGuard.inspectAllThreadStacks(
            linkedMapOf(
                Thread("Binder:1234_1") to Array(600) { frame("sample.Flood$it") },
                Thread("injected-hook-thread") to arrayOf(frame(marker)),
            ),
            appLoader,
        )
        assertEquals(1, prioritized.foreign)
        assertTrue(prioritized.truncated)
    }

    @Test
    fun `unexpected native frames and loader error classes are classified accurately`() {
        val nativeFrames = arrayOf(
            frame("com.eltavine.duckdetector.core.evidence.DetectorStatus", "<init>", native = true),
            frame("com.eltavine.duckdetector.integrity.CardIntegrityAudit", "inspect", native = true),
            frame("java.lang.ClassLoader", "loadClass", native = true),
            frame("java.lang.Object", "hashCode", native = true),
            frame("com.eltavine.duckdetector.core.scan.ScanCoordinator", "start", native = false),
        )
        assertEquals(
            3,
            StackIntegrityGuard.inspectAllThreadStacks(mapOf(Thread() to nativeFrames), testLoader).unexpectedNativeFrames,
        )

        val errorLoader = object : ClassLoader(null) {
            override fun findClass(name: String): Class<*> {
                if (name == "sample.Denied") throw SecurityException()
                throw NoClassDefFoundError()
            }
        }
        assertEquals(
            StackAuditResult(restricted = 1, unavailable = 1),
            StackIntegrityGuard.inspectAllThreadStacks(
                mapOf(Thread() to arrayOf(frame("sample.Denied"), frame("sample.Incomplete"))),
                errorLoader,
            ),
        )
    }

    @Test
    fun `shared library delegation is distinguished from unexpected and unverified loaders`() {
        val sharedMarker = SharedSiblingClass::class.java.name
        val unexpectedMarker = UnexpectedSiblingClass::class.java.name
        val sharedLoader = object : ClassLoader(null) {
            override fun findClass(name: String): Class<*> =
                if (name == sharedMarker) testLoader.loadClass(name) else throw ClassNotFoundException(name)
        }
        val unexpectedLoader = object : ClassLoader(null) {
            override fun findClass(name: String): Class<*> =
                if (name == unexpectedMarker) testLoader.loadClass(name) else throw ClassNotFoundException(name)
        }
        val delegatingAppLoader = object : ClassLoader(null) {
            override fun findClass(name: String): Class<*> = when (name) {
                sharedMarker -> sharedLoader.loadClass(name)
                unexpectedMarker -> unexpectedLoader.loadClass(name)
                else -> throw ClassNotFoundException(name)
            }
        }
        val verifiedShared = StackIntegrityGuard.inspectAllThreadStacks(
            mapOf(Thread("worker") to arrayOf(frame(sharedMarker))),
            delegatingAppLoader,
            sharedLibraryResolver = { loader ->
                if (loader === delegatingAppLoader) SharedLibraryLookup.Available(listOf(testLoader))
                else SharedLibraryLookup.NotApplicable
            },
        )
        assertEquals(StackAuditResult(sharedLibrary = 1), verifiedShared)

        val transitiveAndUnexpected = StackIntegrityGuard.inspectAllThreadStacks(
            mapOf(Thread("worker") to arrayOf(frame(sharedMarker), frame(unexpectedMarker))),
            delegatingAppLoader,
            sharedLibraryResolver = { loader ->
                when {
                    loader === delegatingAppLoader -> SharedLibraryLookup.Available(listOf(sharedLoader))
                    loader === sharedLoader -> SharedLibraryLookup.Available(listOf(testLoader))
                    else -> SharedLibraryLookup.NotApplicable
                }
            },
        )
        // Both markers resolve through testLoader via transitive sharedLoader -> testLoader delegation.
        assertEquals(StackAuditResult(sharedLibrary = 2), transitiveAndUnexpected)

        val confirmedUnexpected = StackIntegrityGuard.inspectAllThreadStacks(
            mapOf(Thread("worker") to arrayOf(frame(unexpectedMarker))),
            delegatingAppLoader,
            sharedLibraryResolver = { loader ->
                if (loader === delegatingAppLoader) SharedLibraryLookup.Available(listOf(sharedLoader))
                else SharedLibraryLookup.NotApplicable
            },
        )
        assertEquals(StackAuditResult(foreign = 1), confirmedUnexpected)

        val unverified = StackIntegrityGuard.inspectAllThreadStacks(
            mapOf(Thread("worker") to arrayOf(frame(sharedMarker))),
            delegatingAppLoader,
            sharedLibraryResolver = { SharedLibraryLookup.Unavailable },
        )
        assertEquals(StackAuditResult(unverifiedOutside = 1), unverified)
    }

    private class ForeignHostClass
    private class SharedSiblingClass
    private class UnexpectedSiblingClass
}
