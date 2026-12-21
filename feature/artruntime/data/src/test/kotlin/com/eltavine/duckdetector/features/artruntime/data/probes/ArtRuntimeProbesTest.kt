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

package com.eltavine.duckdetector.features.artruntime.data.probes

import com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ArtRuntimeProbesTest {

    private val methodProbe = ArtFrameworkMethodFlagProbe()
    private val debuggerProbe = ArtDebuggerTracerProbe()
    private val threadProbe = ArtRuntimeThreadAuditProbe()

    @Test
    fun `method modifier probe flags unexpected Modifier NATIVE on pure-Java framework method`() {
        val result = methodProbe.evaluate(
            listOf(
                AuditedMethodSample("application_oncreate", "Application.onCreate", 0x0001),
                AuditedMethodSample("activity_oncreate", "Activity.onCreate", 0x0004 or 0x0100),
            ),
        )

        assertEquals(2, result.auditedCount)
        assertEquals(1, result.nativeFlaggedCount)
        assertEquals(ArtRuntimeSeverity.DANGER, result.signals.single().severity)
    }

    @Test
    fun `method modifier probe audits both ClassLoader loadClass overloads including two-arg form`() {
        val seen = mutableListOf<Triple<Class<*>, String, List<Class<*>>>>()
        val probe = ArtFrameworkMethodFlagProbe { owner, name, params ->
            seen += Triple(owner, name, params.toList())
            if (name == "loadClass" && params.size == 2) 0x0004 or 0x0100 else 0x0001
        }

        val result = probe.run()

        assertEquals(6, result.expectedCount)
        assertEquals(6, result.auditedCount)
        assertEquals(0, result.failedCount)
        assertTrue(
            seen.any { (owner, name, params) ->
                owner == ClassLoader::class.java &&
                    name == "loadClass" &&
                    params == listOf(String::class.java, Boolean::class.javaPrimitiveType)
            },
        )
        assertEquals(1, result.nativeFlaggedCount)
        assertEquals("method_native_classloader_loadclass_resolve", result.signals.single().id)
    }

    @Test
    fun `debugger probe retains JDWP danger on debuggable build and flags non-zero TracerPid as danger`() {
        val debugBuild = debuggerProbe.evaluate(
            statusLines = listOf("TracerPid:\t0", "Seccomp:\t2"),
            debuggerConnected = true,
            waitingForDebugger = false,
            isAppDebuggable = true,
        )
        assertEquals(ArtRuntimeSeverity.DANGER, debugBuild.signals.single().severity)

        val releasePtraced = debuggerProbe.evaluate(
            statusLines = listOf("TracerPid:\t9912", "Seccomp:\t2"),
            debuggerConnected = false,
            waitingForDebugger = false,
            isAppDebuggable = false,
        )
        assertEquals(9912, releasePtraced.tracerPid)
        assertEquals(ArtRuntimeSeverity.DANGER, releasePtraced.signals.single().severity)
    }

    @Test
    fun waitingOnlyDoesNotMeanDebuggerAttachedAndSeccompRemainsDiagnostic() {
        val result = debuggerProbe.evaluate(
            statusLines = listOf("TracerPid:\t0", "Seccomp:\t0"),
            debuggerConnected = false,
            waitingForDebugger = true,
            isAppDebuggable = true,
        )
        assertEquals(0, result.tracerPid)
        assertEquals(0, result.seccompMode)
        assertEquals(2, result.signals.size)
        assertTrue(result.signals.all { it.severity == ArtRuntimeSeverity.WARNING })
    }

    @Test
    fun `thread audit probe detects gum-js-loop as danger and gmain plus gdbus pair as warning`() {
        val gum = threadProbe.evaluate(
            listOf("100" to "main", "101" to "HeapTaskDaemon", "102" to "gum-js-loop"),
        )
        assertEquals(1, gum.artDaemonThreadCount)
        assertEquals(ArtRuntimeSeverity.DANGER, gum.signals.single().severity)

        val glibPair = threadProbe.evaluate(
            listOf("100" to "main", "103" to "gmain", "104" to "gdbus"),
        )
        assertTrue(glibPair.signals.single().severity == ArtRuntimeSeverity.WARNING)
    }

    @Test
    fun `debugger probe keeps empty, missing, and nonnumeric TracerPid distinct from zero`() {
        listOf(
            emptyList(),
            listOf("Seccomp:\t2"),
            listOf("TracerPid:\tabc", "Seccomp:\t2"),
            listOf("TracerPid:\t-1", "Seccomp:\t2"),
        ).forEach { lines ->
            val result = debuggerProbe.evaluate(
                statusLines = lines,
                debuggerConnected = false,
                waitingForDebugger = false,
                isAppDebuggable = false,
            )
            assertTrue(result.statusReadable)
            assertEquals(-1, result.tracerPid)
        }
    }

    @Test
    fun `partial method lookups, missing TracerPid, and unreadable comm files stay reduced coverage`() {
        val tempRoot = kotlin.io.path.createTempDirectory("artruntime-proc-").toFile()
        try {
            val taskDir = java.io.File(tempRoot, "task").apply { mkdirs() }
            java.io.File(taskDir, "100").apply { mkdirs() } // missing comm file
            java.io.File(taskDir, "101").apply {
                mkdirs()
                java.io.File(this, "comm").writeText("   \n")
            }

            val statusFile = java.io.File(tempRoot, "status").apply {
                writeText("Name:\tapp\nSeccomp:\t2\n")
            }

            val partialMethodProbe = ArtFrameworkMethodFlagProbe { _, name, _ ->
                if (name == "loadClass") error("simulated OEM signature mismatch") else 0x0001
            }

            val repo = com.eltavine.duckdetector.features.artruntime.data.repository.ArtRuntimeRepository(
                isAppDebuggable = false,
                methodFlagProbe = partialMethodProbe,
                debuggerTracerProbe = ArtDebuggerTracerProbe(statusFile),
                threadAuditProbe = ArtRuntimeThreadAuditProbe(taskDir),
            )

            val report = repo.collect()
            assertEquals(6, report.expectedMethodCount)
            assertEquals(4, report.auditedMethodCount)
            assertEquals(2, report.failedMethodCount)
            assertEquals(-1, report.tracerPid)
            assertEquals(0, report.totalTaskCount)
            assertEquals(2, report.unreadableTaskCount)
            assertTrue(report.hasReducedCoverage)
            assertTrue(
                report.methods.all {
                    it.outcome == com.eltavine.duckdetector.features.artruntime.domain.ArtRuntimeMethodOutcome.SUPPORT
                },
            )
        } finally {
            tempRoot.deleteRecursively()
        }
    }
}
