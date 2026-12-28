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

package com.eltavine.duckdetector.features.dangerousapps.data.probes

import com.eltavine.duckdetector.features.dangerousapps.domain.PackageInstallerProbeState
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageInstallerExistenceProbeTest {
    private val baseline = callback(4, -2, true)
    private val existing = callback(4, -100, false)
    private val self = "com.example.self"
    private val absentPrefix = "com.eltavine.probe.absent"

    private fun callback(status: Int, legacy: Int?, missingBase: Boolean) =
        PackageInstallerProbeCall.Callback(
            PackageInstallerProbeSignature(
                status = status,
                legacyStatus = legacy,
                missingExistingBasePackage = missingBase,
            ),
        )

    private fun probe(
        sdkInt: Int = 34,
        budgetMs: Long = 20_000L,
        clock: () -> Long = { 0L },
        respond: suspend (String) -> PackageInstallerProbeCall,
    ): PackageInstallerExistenceProbe {
        var randomIndex = 0
        return PackageInstallerExistenceProbe(
            probePackage = respond,
            sdkInt = sdkInt,
            selfPackageName = self,
            randomPackageName = { "$absentPrefix${randomIndex++}" },
            elapsedRealtimeMs = clock,
            budgetMs = budgetMs,
        )
    }

    @Test fun `agreeing controls and a differing target signature detect the target once`() = runTest {
        val calls = mutableListOf<String>()
        val probe = probe { name ->
            calls += name
            when (name) {
                self, "target.present" -> existing
                else -> baseline
            }
        }
        val outcome = probe.run(listOf("target.present", "target.absent", "target.present"))
        assertEquals(PackageInstallerProbeState.AVAILABLE, outcome.report.state)
        assertEquals(listOf("target.present"), outcome.detectedPackages)
        assertEquals(2, outcome.report.evaluatedTargets)
        assertEquals(2, outcome.report.totalTargets)
        assertEquals(0, outcome.report.failedTargets)
        assertNull(outcome.issue)
        assertEquals(1, calls.count { it == "target.present" })
        assertEquals(1, calls.count { it == "target.absent" })
        assertEquals(2, calls.count { it.startsWith(absentPrefix) })
    }

    @Test fun `disagreeing random controls skip every target`() = runTest {
        val calls = mutableListOf<String>()
        var controlIndex = 0
        val probe = probe { name ->
            calls += name
            if (name.startsWith(absentPrefix) && controlIndex++ == 0) existing else baseline
        }
        val outcome = probe.run(listOf("target.one"))
        assertEquals(PackageInstallerProbeState.CONTROL_MISMATCH, outcome.report.state)
        assertTrue(outcome.detectedPackages.isEmpty())
        assertEquals(2, calls.size)
        assertNotNull(outcome.issue)
    }

    @Test fun `a timed out random control is a control mismatch`() = runTest {
        val calls = mutableListOf<String>()
        val probe = probe { name ->
            calls += name
            if (name.startsWith(absentPrefix) && calls.size == 1) {
                PackageInstallerProbeCall.Timeout
            } else {
                baseline
            }
        }
        val outcome = probe.run(listOf("target.one"))
        assertEquals(PackageInstallerProbeState.CONTROL_MISMATCH, outcome.report.state)
        assertTrue(outcome.detectedPackages.isEmpty())
        assertEquals(2, calls.size)
    }

    @Test fun `a positive control equal to the absent baseline skips every target`() = runTest {
        val calls = mutableListOf<String>()
        val probe = probe { name ->
            calls += name
            baseline
        }
        val outcome = probe.run(listOf("target.one"))
        assertEquals(PackageInstallerProbeState.CONTROL_MISMATCH, outcome.report.state)
        assertTrue(outcome.detectedPackages.isEmpty())
        assertEquals(3, calls.size)
        assertEquals(self, calls.last())
    }

    @Test fun `a failed positive control skips every target`() = runTest {
        val calls = mutableListOf<String>()
        val probe = probe { name ->
            calls += name
            if (name == self) PackageInstallerProbeCall.MissingExtras else baseline
        }
        val outcome = probe.run(listOf("target.one"))
        assertEquals(PackageInstallerProbeState.CONTROL_MISMATCH, outcome.report.state)
        assertTrue(outcome.detectedPackages.isEmpty())
        assertEquals(3, calls.size)
    }

    @Test fun `vendor shifted error codes are still compared relatively`() = runTest {
        val shiftedBaseline = callback(7, -55, true)
        val shiftedExisting = callback(7, -77, false)
        val probe = probe { name ->
            if (name == self || name == "target.present") shiftedExisting else shiftedBaseline
        }
        val outcome = probe.run(listOf("target.present", "target.absent"))
        assertEquals(PackageInstallerProbeState.AVAILABLE, outcome.report.state)
        assertEquals(listOf("target.present"), outcome.detectedPackages)
    }

    @Test fun `missing legacy key still distinguishes by message classification`() = runTest {
        val noLegacyBaseline = callback(4, null, true)
        val noLegacyExisting = callback(4, null, false)
        val probe = probe { name ->
            if (name == self || name == "target.present") noLegacyExisting else noLegacyBaseline
        }
        val outcome = probe.run(listOf("target.present", "target.absent"))
        assertEquals(PackageInstallerProbeState.AVAILABLE, outcome.report.state)
        assertEquals(listOf("target.present"), outcome.detectedPackages)
    }

    @Test fun `a failed or timed out target makes coverage partial and is never absence`() = runTest {
        val probe = probe { name ->
            when (name) {
                self -> existing
                "target.timeout" -> PackageInstallerProbeCall.Timeout
                "target.failure" -> PackageInstallerProbeCall.Failure("boom")
                else -> baseline
            }
        }
        val outcome = probe.run(listOf("target.timeout", "target.failure", "target.absent"))
        assertEquals(PackageInstallerProbeState.PARTIAL, outcome.report.state)
        assertEquals(1, outcome.report.evaluatedTargets)
        assertEquals(3, outcome.report.totalTargets)
        assertEquals(2, outcome.report.failedTargets)
        assertTrue(outcome.detectedPackages.isEmpty())
        assertNotNull(outcome.issue)
    }

    @Test fun `budget exhaustion stops probing and reports partial coverage`() = runTest {
        var now = 0L
        val probe = probe(
            budgetMs = 35L,
            clock = { now },
            respond = { name ->
                now += 10L
                if (name == self || name == "target.present") existing else baseline
            },
        )
        val outcome = probe.run(listOf("target.present", "target.two", "target.three"))
        assertEquals(PackageInstallerProbeState.PARTIAL, outcome.report.state)
        assertEquals(1, outcome.report.evaluatedTargets)
        assertEquals(3, outcome.report.totalTargets)
        assertEquals(0, outcome.report.failedTargets)
        assertEquals(listOf("target.present"), outcome.detectedPackages)
        assertNotNull(outcome.issue)
    }

    @Test fun `unsupported releases skip every probe`() = runTest {
        var calls = 0
        val probe = probe(sdkInt = 33) {
            calls++
            baseline
        }
        val outcome = probe.run(listOf("target.one"))
        assertEquals(PackageInstallerProbeState.UNSUPPORTED, outcome.report.state)
        assertEquals(0, calls)
        assertEquals(1, outcome.report.totalTargets)
        assertTrue(outcome.detectedPackages.isEmpty())
        assertNull(outcome.issue)
    }

    @Test fun `unexpected driver failure is unavailable and not a clean result`() = runTest {
        val probe = probe {
            throw IllegalStateException("session service unavailable")
        }
        val outcome = probe.run(listOf("target.one"))
        assertEquals(PackageInstallerProbeState.UNAVAILABLE, outcome.report.state)
        assertTrue(outcome.detectedPackages.isEmpty())
        assertTrue(outcome.issue.orEmpty().contains("session service unavailable"))
    }

    @Test fun `cancellation propagates`() = runTest {
        val probe = probe {
            throw CancellationException("cancelled")
        }
        val failure = runCatching { probe.run(listOf("target.one")) }.exceptionOrNull()
        assertTrue(failure is CancellationException)
    }
}
