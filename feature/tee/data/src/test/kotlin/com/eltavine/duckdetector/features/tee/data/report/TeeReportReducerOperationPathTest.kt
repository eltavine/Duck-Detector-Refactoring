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

import com.eltavine.duckdetector.features.tee.data.verification.keystore.GcmAadOrder
import com.eltavine.duckdetector.features.tee.data.verification.keystore.OperationErrorPathResult
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.toPackedDomainVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeReportReducerOperationPathTest {

    private val reducer = TeeReportReducer()

    private fun completed(
        updateAadRejected: Boolean? = true,
        oversizedUpdateRejected: Boolean? = true,
        abortInvalidatedHandle: Boolean? = true,
    ) = OperationErrorPathResult(
        executed = true,
        createOperationSucceeded = true,
        updateAadRejected = updateAadRejected,
        oversizedUpdateRejected = oversizedUpdateRejected,
        abortInvalidatedHandle = abortInvalidatedHandle,
        gcmAadOrder = GcmAadOrder.ENFORCED,
        detail = "probe",
    )

    private fun assertRow(result: OperationErrorPathResult, level: TeeSignalLevel, indicators: Int) {
        val artifacts = baseArtifacts(operationErrorPath = result)
        val row = reducer.reduce(artifacts).sections.flatMap { it.items }.single { it.title == ROW_TITLE }
        assertEquals(row.body, level, row.level)
        assertEquals(indicators, collectSupplementaryIndicators(artifacts).count { it.title == ROW_TITLE })
    }

    @Test
    fun `keystore2 enforced divergence stays a fail`() {
        assertRow(completed(oversizedUpdateRejected = false), TeeSignalLevel.FAIL, indicators = 1)
        assertRow(completed(abortInvalidatedHandle = false), TeeSignalLevel.FAIL, indicators = 1)
    }

    @Test
    fun `accepting signing AAD never changes the score or review status`() {
        val accepted = completed(updateAadRejected = false)
        assertRow(accepted, TeeSignalLevel.INFO, indicators = 0)
        val baseline = reducer.reduce(baseArtifacts(operationErrorPath = completed()))
        val report = reducer.reduce(baseArtifacts(operationErrorPath = accepted))
        assertEquals(baseline.tamperScore, report.tamperScore)
        assertEquals(baseline.supplementaryReviewLevel, report.supplementaryReviewLevel)
        assertEquals(baseline.supplementaryIndicatorCount, report.supplementaryIndicatorCount)
        assertEquals(baseline.headline, report.headline)
        assertEquals(baseline.summary, report.summary)
        assertEquals(baseline.collapsedSummary, report.collapsedSummary)
        assertEquals(baseline.verdict, report.verdict)
        assertEquals(baseline.toPackedDomainVerdict(), report.toPackedDomainVerdict())
        assertEquals(baseline.keystoreCoverageLimited, report.keystoreCoverageLimited)
        assertTrue(report.exportText.contains("Operation path: Signing operation accepted AAD"))
    }

    @Test
    fun `complete checks pass and compatibility fallback is informational`() {
        assertRow(completed(), TeeSignalLevel.PASS, indicators = 0)
        assertRow(completed().copy(fallbackCompatParamsUsed = true), TeeSignalLevel.INFO, indicators = 0)
    }

    @Test
    fun `sub-checks that could not run leave the row partially evaluated`() {
        assertRow(completed(updateAadRejected = null), TeeSignalLevel.INFO, indicators = 0)
    }

    @Test
    fun `a probe that did not complete is not a divergence`() {
        val result = OperationErrorPathResult.notCompleted("IKeystoreSecurityLevel binder was unavailable.")
        assertRow(result, TeeSignalLevel.INFO, indicators = 0)
        val row = reducer.reduce(baseArtifacts(operationErrorPath = result))
            .sections.flatMap { it.items }.single { it.title == ROW_TITLE }
        assertEquals("Did not complete • IKeystoreSecurityLevel binder was unavailable.", row.body)
    }

    @Test
    fun `GCM violations take precedence over partial signing evidence and score only once`() {
        val baseline = reducer.reduce(baseArtifacts(operationErrorPath = completed()))
        for (violation in listOf(GcmAadOrder.LATE_AAD_ACCEPTED, GcmAadOrder.ABORT_ACCEPTED_AFTER_INVALID_TAG)) {
            val result = completed(updateAadRejected = null, abortInvalidatedHandle = null)
                .copy(gcmAadOrder = violation)
            assertRow(result, TeeSignalLevel.FAIL, indicators = 1)
            val report = reducer.reduce(baseArtifacts(operationErrorPath = result))
            assertEquals(baseline.tamperScore + 10, report.tamperScore)
            assertEquals(TeeSignalLevel.FAIL, report.supplementaryReviewLevel)
            val expected = if (violation == GcmAadOrder.LATE_AAD_ACCEPTED) {
                "AES-GCM accepted AAD after data"
            } else {
                "AES-GCM abort succeeded after INVALID_TAG"
            }
            assertTrue(report.exportText.contains("Operation path: $expected"))
            assertTrue(report.keystoreCoverageLimited)
            assertRow(result.copy(oversizedUpdateRejected = false), TeeSignalLevel.FAIL, indicators = 1)
        }
    }

    @Test
    fun `unavailable GCM does not hide EC failures or raise a warning`() {
        val partial = completed().copy(gcmAadOrder = GcmAadOrder.INCONCLUSIVE)
        assertRow(partial, TeeSignalLevel.INFO, indicators = 0)
        assertRow(partial.copy(oversizedUpdateRejected = false), TeeSignalLevel.FAIL, indicators = 1)
        assertRow(partial.copy(abortInvalidatedHandle = false), TeeSignalLevel.FAIL, indicators = 1)
    }

    @Test
    fun `only missing required observations reduce coverage without raising the score`() {
        val baseline = reducer.reduce(baseArtifacts(operationErrorPath = completed()))
        for (result in listOf(
            completed(oversizedUpdateRejected = null),
            completed(abortInvalidatedHandle = null),
            completed().copy(gcmAadOrder = GcmAadOrder.INCONCLUSIVE),
            OperationErrorPathResult.notCompleted("denied"),
        )) {
            val report = reducer.reduce(baseArtifacts(operationErrorPath = result))
            assertRow(result, TeeSignalLevel.INFO, indicators = 0)
            assertTrue(report.keystoreCoverageLimited)
            assertEquals(baseline.tamperScore, report.tamperScore)
            assertEquals(baseline.supplementaryIndicatorCount, report.supplementaryIndicatorCount)
        }
        assertFalse(completed(updateAadRejected = null).coverageLimited)
        assertFalse(completed(updateAadRejected = false).coverageLimited)
        assertFalse(OperationErrorPathResult(executed = false, detail = "unsupported").coverageLimited)
    }

    @Test
    fun `signing AAD and fallback never mask a failure or add a second finding`() {
        val baseline = reducer.reduce(baseArtifacts(operationErrorPath = completed()))
        val cases = listOf(
            completed(oversizedUpdateRejected = false),
            completed(abortInvalidatedHandle = false),
            completed().copy(gcmAadOrder = GcmAadOrder.LATE_AAD_ACCEPTED),
            completed().copy(gcmAadOrder = GcmAadOrder.ABORT_ACCEPTED_AFTER_INVALID_TAG),
            completed(oversizedUpdateRejected = false, abortInvalidatedHandle = false)
                .copy(gcmAadOrder = GcmAadOrder.LATE_AAD_ACCEPTED),
        )
        for (case in cases) {
            val result = case.copy(updateAadRejected = false, fallbackCompatParamsUsed = true)
            assertRow(result, TeeSignalLevel.FAIL, indicators = 1)
            val report = reducer.reduce(baseArtifacts(operationErrorPath = result))
            assertEquals(baseline.tamperScore + 10, report.tamperScore)
            assertEquals(baseline.supplementaryIndicatorCount + 1, report.supplementaryIndicatorCount)
        }
    }

    private companion object {
        const val ROW_TITLE = "Operation path"
    }
}
