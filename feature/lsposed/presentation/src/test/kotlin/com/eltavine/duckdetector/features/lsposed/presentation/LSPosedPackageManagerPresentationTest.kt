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

package com.eltavine.duckdetector.features.lsposed.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerObservation
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerStage
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageManagerState
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedPackageManagerPresentationTest {

    private val mapper = LSPosedCardModelMapper()

    private fun report(
        observation: LSPosedPackageManagerObservation,
        signals: List<LSPosedSignal> = emptyList(),
        managerPackageCount: Int = 0,
    ): LSPosedReport = LSPosedReport.loading().copy(
        stage = com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage.READY,
        packageVisibility = LSPosedPackageVisibility.FULL,
        earlyHeap = LSPosedHeapSample(
            captured = true,
            available = true,
            coverageKnown = true,
            coverageComplete = true,
        ),
        signals = signals,
        managerPackageCount = managerPackageCount,
        methods = listOf(
            LSPosedMethodResult(
                method = LSPosedMethod.PACKAGE_MANAGER_PROBE,
                summary = when (observation.state) {
                    LSPosedPackageManagerState.CLEAN_REJECTED -> "Expected rejection (4)"
                    LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION -> "Pending user action (-1)"
                    else -> "Unavailable"
                },
                outcome = when {
                    observation.anomalous -> LSPosedMethodOutcome.WARNING
                    observation.state == LSPosedPackageManagerState.CLEAN_REJECTED ->
                        LSPosedMethodOutcome.CLEAN

                    else -> LSPosedMethodOutcome.SUPPORT
                },
                detail = "state=${observation.state.name}",
            ),
        ),
        packageManagerObservation = observation,
    )

    private val anomaly = LSPosedPackageManagerObservation(
        state = LSPosedPackageManagerState.ANOMALOUS_PENDING_USER_ACTION,
        status = -1,
        callbackReceived = true,
    )

    private val pmSignal = LSPosedSignal(
        id = "package_manager_validation_bypass",
        probe = LSPosedProbe.PACKAGE_MANAGER,
        label = "Package Manager validation bypass",
        value = "Pending user action (-1)",
        group = LSPosedSignalGroup.RUNTIME,
        severity = LSPosedSignalSeverity.WARNING,
        detail = "generic system_server package manager validation anomaly; does not identify LSPosed",
    )

    @Test
    fun `pending user action raises warning signal, method row and impact`() {
        val model = mapper.map(report(anomaly, listOf(pmSignal)))
        assertEquals(DetectorStatus.warning(), model.status)
        assertEquals("Package Manager validation bypass observed", model.verdict)
        assertTrue(model.summary.contains("does not identify LSPosed"))
        val copy = requireNotNull(model.copy)
        assertEquals(lsposedText(LSPosedCopyKey.VERDICT_PACKAGE_MANAGER), copy.verdict)
        assertEquals(lsposedText(LSPosedCopyKey.SUMMARY_PACKAGE_MANAGER), copy.summary)
        assertEquals(
            listOf(
                lsposedText(LSPosedCopyKey.IMPACT_WARNING_PACKAGE_MANAGER),
                lsposedText(LSPosedCopyKey.IMPACT_WARNING_COMMON),
            ),
            copy.impactItems,
        )
        assertTrue(model.impactItems.any {
            it.status == DetectorStatus.warning() && it.text.contains("PackageInstaller")
        })
        assertEquals(1, model.impactItems.count { it.status == DetectorStatus.warning() })
        assertFalse(model.impactItems.any { it.text.contains("Manager packages") })
        assertFalse(model.impactItems.any { it.text.contains("residue") })
        assertTrue(model.runtimeRows.any { it.label == "Package Manager validation bypass" })
        assertTrue(model.methodRows.any {
            it.label == "Package Manager validation" &&
                it.value == "Pending user action (-1)" &&
                it.status == DetectorStatus.warning()
        })
    }

    @Test
    fun `mixed package manager and residue warnings keep both guidance items`() {
        val model = mapper.map(
            report(anomaly, listOf(pmSignal), managerPackageCount = 1),
        )
        assertEquals(
            listOf(
                lsposedText(LSPosedCopyKey.IMPACT_WARNING_PACKAGE_MANAGER),
                lsposedText(LSPosedCopyKey.IMPACT_WARNING_GENERIC),
                lsposedText(LSPosedCopyKey.IMPACT_WARNING_COMMON),
            ),
            model.copy?.impactItems,
        )
        assertTrue(model.impactItems.any {
            it.status == DetectorStatus.warning() && it.text.contains("PackageInstaller")
        })
        assertTrue(model.impactItems.any {
            it.status == DetectorStatus.warning() && it.text.contains("Manager packages")
        })
    }

    @Test
    fun `expected rejection is clean and has no package manager impact`() {
        val observation = LSPosedPackageManagerObservation(
            state = LSPosedPackageManagerState.CLEAN_REJECTED,
            status = 4,
            legacyStatus = -103,
            callbackReceived = true,
        )
        val model = mapper.map(report(observation))
        assertEquals(DetectorStatus.allClear(), model.status)
        assertEquals("No LSPosed/Xposed runtime signal", model.verdict)
        assertTrue(model.impactItems.none { it.text.contains("PackageInstaller") })
        assertTrue(model.methodRows.any {
            it.label == "Package Manager validation" &&
                it.value == "Expected rejection (4)" &&
                it.status == DetectorStatus.allClear()
        })
    }

    @Test
    fun `incomplete package manager results reduce coverage and never read clean`() {
        listOf(
            LSPosedPackageManagerObservation(
                state = LSPosedPackageManagerState.TIMED_OUT,
                timedOut = true,
                stage = LSPosedPackageManagerStage.CREATE_SESSION,
            ),
            LSPosedPackageManagerObservation(
                state = LSPosedPackageManagerState.UNAVAILABLE,
                stage = LSPosedPackageManagerStage.CREATE_SESSION,
                exceptionMessage = "User restriction prevents installing",
            ),
            LSPosedPackageManagerObservation(
                state = LSPosedPackageManagerState.OTHER_STATUS,
                callbackReceived = true,
            ),
            LSPosedPackageManagerObservation(
                state = LSPosedPackageManagerState.UNSUPPORTED,
                detail = "Host is a device or profile owner on API < 31",
            ),
        ).forEach { observation ->
            val model = mapper.map(report(observation))
            assertEquals(DetectorStatus.info(InfoKind.SUPPORT), model.status)
            assertEquals("LSPosed scan has reduced coverage", model.verdict)
            assertTrue(model.runtimeRows.any {
                it.label == "Runtime probes" && it.value == "Unavailable"
            })
            assertTrue(model.methodRows.any {
                it.label == "Package Manager validation" &&
                    it.status == DetectorStatus.info(InfoKind.SUPPORT)
            })
        }
    }

    @Test
    fun `independent warning and danger signals keep precedence over incomplete coverage`() {
        val incomplete = LSPosedPackageManagerObservation(
            state = LSPosedPackageManagerState.TIMED_OUT,
            timedOut = true,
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
        val warningModel = mapper.map(report(incomplete, listOf(warning)))
        assertEquals(DetectorStatus.warning(), warningModel.status)
        assertEquals("1 LSPosed residue signal(s)", warningModel.verdict)
        val dangerModel = mapper.map(report(incomplete, listOf(danger)))
        assertEquals(DetectorStatus.danger(), dangerModel.status)
        assertEquals("1 high-risk LSPosed signal(s)", dangerModel.verdict)
    }
}
