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

package com.eltavine.duckdetector.features.lsposed.data.probes

import com.eltavine.duckdetector.features.lsposed.domain.toDetectorStatus
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LegacySystemServerProbeTest {
    private val expected = "java.lang.IllegalArgumentException: Argument expected after \"path\"\n" +
        "at com.android.server.pm.PackageManagerShellCommand.runPath(PackageManagerShellCommand.java:756)"

    @Test fun `expected stack without marker is negative`() {
        val result = LegacySystemServerProbe.interpret(expected)
        assertEquals(LSPosedMethodOutcome.CLEAN, result.outcome)
        assertTrue(result.signals.isEmpty())
    }

    @Test fun `native test hook token in validated server output is detected`() {
        for (token in listOf("LSPHooker", "kr328.magic")) {
            val result = LegacySystemServerProbe.interpret("$expected\nat $token.invoke")
            assertEquals(LSPosedMethodOutcome.DETECTED, result.outcome)
            assertEquals(1, result.signals.size)
            assertEquals(com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity.DANGER,
                result.signals.single().severity)
        }
    }

    @Test fun `unusual OEM reply with known hook token remains positive`() {
        for (token in listOf("LSPHooker", "kr328.magic")) {
            val result = LegacySystemServerProbe.interpret("OEM-specific exception from $token")
            assertEquals(LSPosedMethodOutcome.DETECTED, result.outcome)
            assertEquals(1, result.signals.size)
        }
    }

    @Test fun `denied or unexpected output is not clean or positive`() {
        for (output in listOf("", "SecurityException", "PackageManagerShellCommand")) {
            val result = LegacySystemServerProbe.interpret(output)
            assertEquals(LSPosedMethodOutcome.SUPPORT, result.outcome)
            assertTrue(result.coverageLimited)
            assertTrue(result.signals.isEmpty())
        }
    }

    @Test
    fun `applicable legacy binder failures reduce card coverage`() {
        val ready = com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport.loading().copy(
            stage = com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage.READY,
            nativeAvailable = true, nativeMapsAvailable = true, nativeHeapAvailable = true,
            earlyHeap = com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample(
                captured = true, available = true, scannedRegions = 3,
                coverageKnown = true, coverageComplete = true,
            ),
            runtimeHeap = com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample(
                captured = true, available = true, scannedRegions = 3,
                coverageKnown = true, coverageComplete = true,
            ),
            zygotePermissionAvailable = true, runtimeArtifactAvailable = true,
            logcatAvailable = true, dirtyPolicyAvailable = true,
            packageVisibility = com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility.FULL,
        )
        assertEquals(com.eltavine.duckdetector.core.evidence.DetectorStatus.allClear(), ready.toDetectorStatus())
        for (report in listOf(ready.copy(legacyServerCoverageLimited = true), ready.copy(legacyTimingCoverageLimited = true))) {
            assertEquals(com.eltavine.duckdetector.core.evidence.DetectorStatus.info(
                com.eltavine.duckdetector.core.evidence.InfoKind.SUPPORT), report.toDetectorStatus())
        }
    }
}
