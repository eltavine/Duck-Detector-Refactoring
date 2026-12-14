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

import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedClassLoaderCensus
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderMetricKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedClassLoaderInfoPresentationTest {

    private val mapper = LSPosedCardModelMapper()

    @Test
    fun countGapIsInfoNotAnInjectionWarning() {
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            nativeArtClassLoaderAvailable = true,
            nativeArtClassLoaderCount = 8,
            classLoaderCensus = census(8, 5),
            methods = listOf(
                LSPosedMethodResult(
                    method = LSPosedMethod.ART_CLASSLOADERS,
                    summary = "8 (5 count gap)",
                    outcome = LSPosedMethodOutcome.INFO,
                    detail = "Diagnostic",
                ),
            ),
        )
        val model = mapper.map(report)

        assertTrue(model.classLoaderOverview.showScopeVerificationHint)
        assertEquals(0, report.warningSignalCount)
        assertEquals(0, report.dangerSignalCount)
        assertEquals(DetectionSeverity.ALL_CLEAR,
            model.classLoaderOverview.metrics.single {
                it.kind == LSPosedClassLoaderMetricKind.ART_CLASSLINKER
            }.status.severity)
        assertEquals(DetectionSeverity.INFO,
            model.classLoaderOverview.metrics.single {
                it.kind == LSPosedClassLoaderMetricKind.CENSUS_GAP
            }.status.severity)
        assertEquals(DetectionSeverity.INFO,
            model.scanRows.single { it.label == "ART ClassLoaders" }.status.severity)
        assertEquals(DetectionSeverity.INFO,
            model.methodRows.single { it.label == "ART ClassLoaders" }.status.severity)
    }

    @Test
    fun independentNativeArtWarningStillRaisesReviewStatus() {
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            nativeArtClassLoaderAvailable = true,
            nativeArtClassLoaderCount = 18,
            nativeArtClassLoaderHitCount = 1,
            classLoaderCensus = census(18, 15),
        )
        val model = mapper.map(report)

        assertEquals(DetectionSeverity.WARNING,
            model.scanRows.single { it.label == "ART ClassLoaders" }.status.severity)
        assertEquals(DetectionSeverity.WARNING,
            model.classLoaderOverview.metrics.single {
                it.kind == LSPosedClassLoaderMetricKind.ART_CLASSLINKER
            }.status.severity)
        assertEquals(DetectionSeverity.INFO,
            model.classLoaderOverview.metrics.single {
                it.kind == LSPosedClassLoaderMetricKind.CENSUS_GAP
            }.status.severity)
    }

    private fun census(artCount: Int, gap: Int) = LSPosedClassLoaderCensus(
        jvmReachableCount = 3,
        artRegisteredCount = artCount,
        censusGapCount = gap,
        artAvailable = true,
    )
}
