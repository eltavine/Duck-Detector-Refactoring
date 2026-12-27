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

package com.eltavine.duckdetector.features.lsposed.domain

import com.eltavine.duckdetector.core.evidence.DomainVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedPackageManagerCoverageTest {

    private fun readyReport(
        observation: LSPosedPackageManagerObservation,
        signals: List<LSPosedSignal> = emptyList(),
    ): LSPosedReport = LSPosedReport.loading().copy(
        stage = LSPosedStage.READY,
        packageVisibility = LSPosedPackageVisibility.FULL,
        earlyHeap = LSPosedHeapSample(
            captured = true,
            available = true,
            coverageKnown = true,
            coverageComplete = true,
        ),
        packageManagerObservation = observation,
        signals = signals,
    )

    @Test
    fun `only clean rejection and pending user action complete coverage`() {
        assertTrue(
            LSPosedPackageManagerObservation(
                state = LSPosedPackageManagerState.CLEAN_REJECTED,
            ).hasCompleteCoverage,
        )
        assertTrue(
            LSPosedPackageManagerObservation(
                state = LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION,
            ).hasCompleteCoverage,
        )
        listOf(
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.OTHER_STATUS),
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.TIMED_OUT),
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.UNAVAILABLE),
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.UNSUPPORTED),
        ).forEach { observation ->
            assertFalse(observation.hasCompleteCoverage)
        }
    }

    @Test
    fun `expected rejection stays complete while incomplete results reduce coverage`() {
        val clean = readyReport(
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.CLEAN_REJECTED),
        )
        assertFalse(clean.hasReducedCoverage())
        assertEquals(DomainVerdict.ALL_CLEAR, clean.toPackedDomainVerdict())

        listOf(
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.OTHER_STATUS),
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.TIMED_OUT),
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.UNAVAILABLE),
            LSPosedPackageManagerObservation(state = LSPosedPackageManagerState.UNSUPPORTED),
        ).forEach { observation ->
            val report = readyReport(observation)
            assertTrue(report.hasReducedCoverage())
            assertEquals(DomainVerdict.SUPPORT, report.toPackedDomainVerdict())
        }
    }

    @Test
    fun `independent warning and danger signals keep precedence over incomplete coverage`() {
        val incomplete = LSPosedPackageManagerObservation(
            state = LSPosedPackageManagerState.TIMED_OUT,
        )
        val warning = LSPosedSignal(
            id = "package_residue",
            probe = LSPosedProbe.PACKAGE,
            label = "Residue",
            value = "Installed",
            group = LSPosedSignalGroup.PACKAGES,
            severity = LSPosedSignalSeverity.WARNING,
            detail = "Package residue",
        )
        val danger = LSPosedSignal(
            id = "loaded_class",
            probe = LSPosedProbe.CLASS,
            label = "Loaded class",
            value = "Loaded",
            group = LSPosedSignalGroup.RUNTIME,
            severity = LSPosedSignalSeverity.DANGER,
            detail = "Loaded class",
        )
        assertEquals(
            DomainVerdict.WARNING,
            readyReport(incomplete, listOf(warning)).toPackedDomainVerdict(),
        )
        assertEquals(
            DomainVerdict.DANGER,
            readyReport(incomplete, listOf(danger)).toPackedDomainVerdict(),
        )
    }
}
