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

package com.eltavine.duckdetector.core.ui.detector

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StackIntegrityGuardTest {

    @Test
    fun `clean application and framework stack frames pass without tampering`() {
        val appLoader = requireNotNull(StackIntegrityGuardTest::class.java.classLoader)
        val frames = arrayOf(
            StackTraceElement("java.lang.Thread", "getStackTrace", "Thread.java", 1),
            StackTraceElement("kotlin.coroutines.jvm.internal.BaseContinuationImpl", "resumeWith", "ContinuationImpl.kt", 33),
            StackTraceElement("androidx.lifecycle.ViewModel", "clear", "ViewModel.java", 42),
            StackTraceElement("com.sun.proxy.\$Proxy12", "invoke", null, -1),
            StackTraceElement(StackIntegrityGuardTest::class.java.name, "test", "StackIntegrityGuardTest.kt", 10),
        )

        val result = StackIntegrityGuard.inspectStackFrames(frames, appLoader)

        assertFalse(result.isTampered)
        assertEquals(emptyList<String>(), result.frames)
    }

    @Test
    fun `unresolvable frame from isolated container triggers UNRESOLVABLE flag`() {
        val appLoader = requireNotNull(StackIntegrityGuardTest::class.java.classLoader)
        val frames = arrayOf(
            StackTraceElement("dev.duck.bypass.InMemoryHookFrame", "afterHookedMethod", "Hook.kt", 19),
            StackTraceElement(StackIntegrityGuardTest::class.java.name, "test", "StackIntegrityGuardTest.kt", 10),
        )

        val result = StackIntegrityGuard.inspectStackFrames(frames, appLoader)

        assertTrue(result.isTampered)
        assertEquals(listOf("UNRESOLVABLE:dev.duck.bypass.InMemoryHookFrame"), result.frames)
    }

    @Test
    fun `frame loaded by foreign ClassLoader outside parent chain triggers FOREIGN_LOADER`() {
        val foreignLoader = object : ClassLoader(null) {}
        val appLoader = object : ClassLoader(null) {
            override fun loadClass(name: String, resolve: Boolean): Class<*> {
                if (name == "com.example.ForeignLoadedMarker") {
                    return ForeignHostClass::class.java
                }
                return super.loadClass(name, resolve)
            }
        }
        // ForeignHostClass is loaded by the test/system ClassLoader, which is NOT in appLoader's
        // parent chain (appLoader has null bootstrap parent).
        val frames = arrayOf(
            StackTraceElement("com.example.ForeignLoadedMarker", "hook", "Foreign.kt", 7),
        )

        val result = StackIntegrityGuard.inspectStackFrames(frames, appLoader)

        assertTrue(result.isTampered)
        assertEquals(1, result.frames.size)
        assertTrue(result.frames.single().startsWith("FOREIGN_LOADER:"))
        assertTrue(result.frames.single().endsWith(":com.example.ForeignLoadedMarker"))
        assertFalse(foreignLoader == appLoader)
    }

    @Test
    fun `background worker thread stack outside app loader is caught by inspectAllThreadStacks`() {
        val appLoader = requireNotNull(StackIntegrityGuardTest::class.java.classLoader)
        val mainThread = Thread("main")
        val workerThread = Thread("DuckAllPass-worker")
        val threadStacks = mapOf(
            mainThread to arrayOf(
                StackTraceElement(StackIntegrityGuardTest::class.java.name, "test", "StackIntegrityGuardTest.kt", 10),
            ),
            workerThread to arrayOf(
                StackTraceElement("java.util.concurrent.LinkedBlockingQueue", "take", "LinkedBlockingQueue.java", 435),
                StackTraceElement("dev.duck.bypass.DuckBypassModule\$2", "run", "DuckBypassModule.java", 142),
            ),
        )

        val result = StackIntegrityGuard.inspectAllThreadStacks(threadStacks, appLoader)

        assertTrue(result.isTampered)
        assertEquals(listOf("UNRESOLVABLE:dev.duck.bypass.DuckBypassModule\$2"), result.frames)
    }

    private class ForeignHostClass
}
