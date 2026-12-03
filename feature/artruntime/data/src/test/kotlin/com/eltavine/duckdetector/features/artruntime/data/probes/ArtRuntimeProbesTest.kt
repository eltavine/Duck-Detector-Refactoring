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
    fun `debugger probe downgrades JDWP to warning on debuggable build and flags non-zero TracerPid as danger`() {
        val debugBuild = debuggerProbe.evaluate(
            statusLines = listOf("TracerPid:\t0", "Seccomp:\t2"),
            debuggerConnected = true,
            waitingForDebugger = false,
            isAppDebuggable = true,
        )
        assertEquals(ArtRuntimeSeverity.WARNING, debugBuild.signals.single().severity)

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
}
