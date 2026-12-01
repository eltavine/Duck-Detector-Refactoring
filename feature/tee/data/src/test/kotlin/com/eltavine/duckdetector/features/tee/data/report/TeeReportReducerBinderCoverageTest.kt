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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.data.native.NativeTeeSnapshot
import com.eltavine.duckdetector.features.tee.data.verification.keystore.CertificateComparison
import com.eltavine.duckdetector.features.tee.data.verification.keystore.BinderChainConsistencyResult
import com.eltavine.duckdetector.features.tee.data.verification.keystore.BinderHookBootstrapResult
import com.eltavine.duckdetector.features.tee.data.verification.keystore.BinderPatchModeResult
import com.eltavine.duckdetector.features.tee.data.verification.keystore.LegacyKeystorePathResult
import com.eltavine.duckdetector.features.tee.data.verification.keystore.ListEntriesConsistencyResult
import com.eltavine.duckdetector.features.tee.data.verification.keystore.TimingAnomalyResult
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.toDetectorStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeReportReducerBinderCoverageTest {
    private val reducer = TeeReportReducer()

    @Test
    fun `confirmed alias contradictions survive incomplete comparison`() {
        val baseline = reducer.reduce(baseArtifacts())
        for (result in listOf(
            BinderChainConsistencyResult(executed = true, hookInstalled = true,
                repeatedLifecycleContradiction = true, detail = "second alias absent"),
            BinderChainConsistencyResult(executed = true, hookInstalled = true,
                aliasMissingBeforeDelete = true, detail = "alias absent before deletion"),
        )) {
            val report = reducer.reduce(baseArtifacts(binderChainConsistency = result))
            assertTrue(report.tamperScore > baseline.tamperScore)
            assertEquals(TeeSignalLevel.FAIL, report.sections.single { it.title == "Checks" }.items.single { it.title == "Binder chain" }.level)
        }
    }

    @Test
    fun `missing capture is coverage limited without adding tamper score`() {
        val baseline = reducer.reduce(baseArtifacts())
        val report = reducer.reduce(baseArtifacts(
            binderChainConsistency = BinderChainConsistencyResult(
                executed = true, hookInstalled = true, activeProbeRepeated = true,
                activeProbeSecondCycleSucceeded = true, detail = "missing certificates",
            ),
        ))
        assertTrue(report.keystoreCoverageLimited)
        assertEquals(baseline.tamperScore, report.tamperScore)
        assertEquals(baseline.supplementaryIndicatorCount, report.supplementaryIndicatorCount)
        assertEquals(TeeSignalLevel.INFO, report.sections.single { it.title == "Checks" }.items.single { it.title == "Binder chain" }.level)
    }

    @Test
    fun `native test missing intercepted keystore2 material remains fail despite direct binder match`() {
        val baseline = reducer.reduce(baseArtifacts())
        for (missing in listOf(
            "cycle1: NativeTest: intercepted getKeyEntry leaf missing after Java certificate retrieval",
            "cycle2: NativeTest: intercepted generateKey leaf missing after successful generation",
            "cycle1: NativeTest: issuer certificate missing from generated Java chain",
        )) {
            val report = reducer.reduce(baseArtifacts(
                binderChainConsistency = BinderChainConsistencyResult(
                    executed = true,
                    hookInstalled = true,
                    activeProbeRepeated = true,
                    activeProbeSecondCycleSucceeded = true,
                    javaComparison = CertificateComparison.MATCH,
                    generateComparison = CertificateComparison.MATCH,
                    nativeTestFailureReasons = listOf(missing),
                    coverageComplete = false,
                    detail = missing,
                ),
            ))
            assertEquals(TeeSignalLevel.FAIL,
                report.sections.single { it.title == "Checks" }.items.single { it.title == "Binder chain" }.level)
            assertEquals(TeeSignalLevel.FAIL, report.supplementaryReviewLevel)
            assertTrue(report.tamperScore > baseline.tamperScore)
        }
    }

    @Test
    fun `independent hook failures retain fail and independent scores`() {
        val baseline = reducer.reduce(baseArtifacts())
        val report = reducer.reduce(baseArtifacts(
            binderHookBootstrap = BinderHookBootstrapResult(executed = true, hookInstalled = false, detail = "denied"),
            binderChainConsistency = BinderChainConsistencyResult(
                executed = true, hookInstallFailed = true, detail = "installation failed",
            ),
            binderPatchMode = BinderPatchModeResult(
                executed = true, hookInstallFailed = true, detail = "installation failed",
            ),
        ))
        assertEquals(TeeVerdict.CONSISTENT, report.verdict)
        assertEquals(TeeSignalLevel.FAIL, report.supplementaryReviewLevel)
        assertEquals(baseline.supplementaryIndicatorCount + 3, report.supplementaryIndicatorCount)
        assertEquals(baseline.tamperScore + 30, report.tamperScore)
        assertTrue(report.keystoreCoverageLimited)
        val checks = report.sections.single { it.title == "Checks" }.items
        for (title in listOf("Binder hook", "Binder chain", "Patch mode")) {
            assertEquals(TeeSignalLevel.FAIL, checks.single { it.title == title }.level)
        }
        assertEquals(com.eltavine.duckdetector.core.evidence.DetectionSeverity.DANGER,
            report.toDetectorStatus().severity)
    }

    @Test
    fun `confirmed first comparison and independent patch result retain separate scores`() {
        val baseline = reducer.reduce(baseArtifacts())
        val report = reducer.reduce(baseArtifacts(
            binderChainConsistency = BinderChainConsistencyResult(
                executed = true, hookInstalled = true, activeProbeRepeated = true,
                activeProbeSecondCycleSucceeded = false,
                generateComparison = CertificateComparison.MISMATCH, detail = "first mismatch; second unavailable",
            ),
            binderPatchMode = BinderPatchModeResult(
                executed = true, hookInstalled = true, generateMaterialAvailable = true,
                keyEntryMaterialAvailable = true, chainDiffers = true, detail = "same mismatch",
            ),
        ))
        assertTrue(report.keystoreCoverageLimited)
        assertEquals(baseline.supplementaryIndicatorCount + 2, report.supplementaryIndicatorCount)
        assertEquals(TeeSignalLevel.FAIL, report.sections.single { it.title == "Checks" }.items.single { it.title == "Binder chain" }.level)
    }

    @Test
    fun `legacy SPKI anomaly is independent of captured chain`() {
        val report = reducer.reduce(baseArtifacts(
            legacyKeystorePath = LegacyKeystorePathResult(
                executed = true, hookInstalled = true, suspiciousLeafIssuerSpki = true, detail = "same key",
            ),
        ))
        assertEquals(TeeSignalLevel.FAIL, report.sections.single { it.title == "Checks" }.items.single { it.title == "Legacy keystore" }.level)
    }

    @Test
    fun `native test legacy single certificate failure remains fail even with matching captured leaf`() {
        val report = reducer.reduce(baseArtifacts(
            legacyKeystorePath = LegacyKeystorePathResult(
                executed = true,
                hookInstalled = true,
                legacyMaterialAvailable = true,
                chainMatches = true,
                certificateChainTooShort = true,
                detail = "Java KeyStore returned no issuer certificate",
            ),
        ))
        assertEquals(TeeSignalLevel.FAIL,
            report.sections.single { it.title == "Checks" }.items.single { it.title == "Legacy keystore" }.level)
        assertEquals(TeeSignalLevel.FAIL, report.supplementaryReviewLevel)
        assertTrue(report.tamperScore > reducer.reduce(baseArtifacts()).tamperScore)
    }

    @Test
    fun `original Keystore1 missing leaf after hook is fail not incomplete INFO`() {
        for (captured in listOf(true, false)) {
            val report = reducer.reduce(baseArtifacts(
                legacyKeystorePath = LegacyKeystorePathResult(
                    executed = true, hookInstalled = true,
                    hookCaptureObserved = captured, hookLeafMissing = true,
                    detail = "missing leaf after successful generation",
                ),
            ))
            assertEquals(TeeSignalLevel.FAIL,
                report.sections.single { it.title == "Checks" }.items.single { it.title == "Legacy keystore" }.level)
            assertEquals(TeeSignalLevel.FAIL, report.supplementaryReviewLevel)
        }
    }

    @Test
    fun `legacy bootstrap and private mismatches remain independent failures`() {
        for (result in listOf(
            LegacyKeystorePathResult(executed = true, hookInstallFailed = true, detail = "hook denied"),
            LegacyKeystorePathResult(executed = true, hookInstalled = true,
                privateBinderChainMismatch = true, detail = "direct mismatch"),
            LegacyKeystorePathResult(executed = true, hookInstalled = true,
                executionFailed = true, detail = "failed generation"),
        )) {
            val report = reducer.reduce(baseArtifacts(legacyKeystorePath = result))
            assertEquals(TeeSignalLevel.FAIL,
                report.sections.single { it.title == "Checks" }.items.single { it.title == "Legacy keystore" }.level)
        }
    }

    @Test
    fun `patch operation failure retains fail after hook installation`() {
        val report = reducer.reduce(baseArtifacts(
            binderPatchMode = BinderPatchModeResult(
                executed = true, hookInstalled = true, executionFailed = true, detail = "generate failed",
            ),
        ))
        assertEquals(TeeSignalLevel.FAIL, report.sections.single { it.title == "Checks" }.items.single { it.title == "Patch mode" }.level)
    }

    @Test
    fun `legacy leaf mismatch retains fail even without complete CA material`() {
        val report = reducer.reduce(baseArtifacts(
            legacyKeystorePath = LegacyKeystorePathResult(
                executed = true, hookInstalled = true, leafDiffers = true, detail = "leaf differs; CA unavailable",
            ),
        ))
        assertEquals(TeeSignalLevel.FAIL, report.sections.single { it.title == "Checks" }.items.single { it.title == "Legacy keystore" }.level)
    }

}
