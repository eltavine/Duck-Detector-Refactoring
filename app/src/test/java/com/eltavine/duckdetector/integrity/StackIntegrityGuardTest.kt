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
import org.junit.Test

class StackIntegrityGuardTest {
    private val testLoader = requireNotNull(javaClass.classLoader)
    private val marker = ForeignHostClass::class.java.name

    private fun frame(name: String) = StackTraceElement(name, "run", "Sample.kt", 1)

    @Test
    fun `application names resolve and platform or proxy frames are ignored`() {
        val frames = arrayOf(frame("java.lang.Thread"), frame("androidx.lifecycle.ViewModel"),
            frame("sample.\$Proxy12"), frame(marker))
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
