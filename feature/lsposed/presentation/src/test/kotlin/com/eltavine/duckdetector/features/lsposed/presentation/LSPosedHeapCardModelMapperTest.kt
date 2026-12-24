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
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapEvidence
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapAssessment
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapClassification
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapEvidenceEvaluator
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedRowIcon
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedHeapCardModelMapperTest {

    private val mapper = LSPosedCardModelMapper()

    @Test fun heapActionsAreAvailableEvenWithoutHits() {
        val model = mapper.map(LSPosedReport.loading().copy(stage = LSPosedStage.READY))
        assertEquals(
            setOf("Native heap", "Early heap", "Heap assessment"),
            model.scanRows.filter { it.canExportHeap }.map { it.label }.toSet(),
        )
    }

    @Test
    fun `both positive stages without independent evidence remain warning throughout UI`() {
        val observation = LSPosedHeapEvidence(
            keyword = "org.lsposed",
            identifier = "org.lsposed.heap_positive_control",
            region = "[anon:dalvik-main space]",
            phase = "runtime-scan",
            sample = "head",
            regionOffset = 42,
            startupArgumentLike = false,
        )
        val early = LSPosedHeapSample(
            captured = true, available = true, hitCount = 1, scannedRegions = 3,
            matches = listOf(observation.copy(phase = "early-native-activity")),
        )
        val runtime = LSPosedHeapSample(
            captured = true, available = true, hitCount = 1, scannedRegions = 4,
            matches = listOf(observation),
        )
        val assessment = LSPosedHeapEvidenceEvaluator.evaluate(early, runtime, emptyList())
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            earlyHeap = early,
            runtimeHeap = runtime,
            nativeHeapHitCount = 1,
            nativeHeapScannedRegions = 4,
            heapAssessment = assessment,
            signals = listOf(LSPosedSignal(
                id = "native_heap_early",
                probe = LSPosedProbe.NATIVE_TRACE,
                label = "Early heap residual",
                value = "Residual",
                group = LSPosedSignalGroup.NATIVE,
                severity = assessment.heapSeverity!!,
                detail = "startup heap",
            )),
        )
        val model = mapper.map(report)
        assertEquals(DetectionSeverity.WARNING, model.status.severity)
        assertEquals(DetectionSeverity.INFO, model.scanRows.single { it.label == "Native heap" }.status.severity)
        assertEquals(DetectionSeverity.WARNING, model.scanRows.single { it.label == "Early heap" }.status.severity)
        assertEquals(DetectionSeverity.WARNING, model.scanRows.single { it.label == "Heap assessment" }.status.severity)
        assertTrue(model.summary.contains("Early Heap bytes"))
        assertEquals(0, report.dangerSignalCount)
        assertEquals(1, report.warningSignalCount)
    }

    @Test
    fun `manager package heap bytes retain warning across the UI`() {
        val sample = LSPosedHeapSample(
            captured = true, available = true, hitCount = 1, scannedRegions = 3,
            coverageKnown = true, coverageComplete = true,
            matches = listOf(LSPosedHeapEvidence(
                keyword = "org.lsposed",
                identifier = "org.lsposed.example_manager",
                region = "[anon:dalvik-main space (region space)]",
                phase = "early-native-activity",
                sample = "resident",
                regionOffset = 834852,
                startupArgumentLike = false,
            )),
        )
        val assessment = LSPosedHeapEvidenceEvaluator.evaluate(sample, sample, emptyList())
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            packageVisibility = LSPosedPackageVisibility.FULL,
            earlyHeap = sample,
            runtimeHeap = sample,
            nativeHeapHitCount = 1,
            nativeHeapScannedRegions = 3,
            heapAssessment = assessment,
            signals = listOf(LSPosedSignal(
                id = "native_heap_early",
                probe = LSPosedProbe.NATIVE_TRACE,
                label = "Early heap residual",
                value = "Residual",
                group = LSPosedSignalGroup.NATIVE,
                severity = assessment.heapSeverity!!,
                detail = "passive package",
            )),
        )
        val model = mapper.map(report)
        assertEquals(DetectionSeverity.WARNING, model.status.severity)
        assertEquals(DetectionSeverity.WARNING, model.scanRows.single { it.label == "Early heap" }.status.severity)
        assertEquals(DetectionSeverity.WARNING, model.scanRows.single { it.label == "Heap assessment" }.status.severity)
        assertEquals("1 LSPosed residue signal(s)", model.verdict)
        assertEquals(1, report.warningSignalCount)
        assertEquals(0, report.dangerSignalCount)
    }

    @Test
    fun `heap detail distinguishes a complete identifier from a bare keyword`() {
        val raw = LSPosedHeapEvidence(
            keyword = "lsposed",
            identifier = null,
            region = "[anon:dalvik-main space (region space)]",
            phase = "early-native-activity",
            sample = "resident",
            regionOffset = 6731491,
            startupArgumentLike = false,
            surroundingToken = "io.github.lsposed.disableflagsecure",
        )
        val identified = raw.copy(
            keyword = "org.lsposed",
            identifier = "org.lsposed.example_manager",
            regionOffset = 834852,
        )
        val sample = LSPosedHeapSample(
            captured = true, available = true, hitCount = 1, scannedRegions = 3,
            matches = listOf(raw, identified),
        )
        val model = mapper.map(LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            earlyHeap = sample,
            runtimeHeap = sample,
            nativeHeapAvailable = true,
            nativeHeapHitCount = 1,
            nativeHeapScannedRegions = 3,
            heapAssessment = LSPosedHeapEvidenceEvaluator.evaluate(sample, sample, emptyList()),
        ))
        val detail = model.scanRows.single { it.label == "Early heap" }.detail!!
        assertTrue(detail.contains("Complete candidate identifier: org.lsposed.example_manager"))
        assertTrue(detail.contains("Keyword only: lsposed (full package/class name not recovered)"))
        assertTrue(detail.contains("Contiguous token (diagnostic only): io.github.lsposed.disableflagsecure"))
        assertTrue(detail.contains("6731491"))
        assertTrue(detail.contains("834852"))
        assertEquals(DetectionSeverity.WARNING, model.scanRows.single { it.label == "Early heap" }.status.severity)
    }

    @Test
    fun `independent maps evidence corroborates early heap throughout UI`() {
        val early = LSPosedHeapSample(
            captured = true,
            available = true,
            hitCount = 1,
            scannedRegions = 3,
        )
        val runtime = LSPosedHeapSample(
            captured = true, available = true, scannedRegions = 4,
            coverageKnown = true, coverageComplete = true,
        )
        val maps = LSPosedSignal(
            id = "native_maps_0",
            probe = LSPosedProbe.NATIVE_TRACE,
            label = "Native maps",
            value = "Mapped",
            group = LSPosedSignalGroup.NATIVE,
            severity = LSPosedSignalSeverity.DANGER,
            detail = "Independent native mapping",
        )
        val assessment = LSPosedHeapEvidenceEvaluator.evaluate(early, runtime, listOf(maps))
        val earlySignal = LSPosedSignal(
            id = "native_heap_early",
            probe = LSPosedProbe.NATIVE_TRACE,
            label = "Early heap residual",
            value = "Residual",
            group = LSPosedSignalGroup.NATIVE,
            severity = assessment.heapSeverity!!,
            detail = "Early captured keyword",
        )
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            nativeHeapScannedRegions = 4,
            nativeMapsHitCount = 1,
            earlyHeap = early,
            runtimeHeap = runtime,
            heapAssessment = assessment,
            signals = listOf(maps, earlySignal),
        )
        val model = mapper.map(report)
        assertEquals(LSPosedHeapClassification.CORROBORATED_EARLY, assessment.classification)
        assertEquals(2, report.dangerSignalCount)
        assertEquals(DetectionSeverity.DANGER, model.status.severity)
        assertEquals(DetectionSeverity.DANGER, model.scanRows.single { it.label == "Early heap" }.status.severity)
        assertEquals(DetectionSeverity.DANGER, model.scanRows.single { it.label == "Heap assessment" }.status.severity)
        assertEquals(DetectionSeverity.ALL_CLEAR, model.scanRows.single { it.label == "Native heap" }.status.severity)
    }

    @Test
    fun `isolated runtime heap stays diagnostic and does not raise the verdict`() {
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            packageVisibility = LSPosedPackageVisibility.FULL,
            nativeAvailable = true,
            nativeMapsAvailable = true,
            nativeHeapAvailable = true,
            zygotePermissionAvailable = true,
            runtimeArtifactAvailable = true,
            logcatAvailable = true,
            dirtyPolicyAvailable = true,
            earlyHeap = LSPosedHeapSample(
                captured = true, available = true, coverageKnown = true, coverageComplete = true,
            ),
            nativeHeapHitCount = 1,
            nativeHeapScannedRegions = 4,
            runtimeHeap = LSPosedHeapSample(captured = true, available = true, hitCount = 1, scannedRegions = 4,
                matches = listOf(LSPosedHeapEvidence(
                    keyword = "org.lsposed",
                    identifier = "org.lsposed.example_manager",
                    region = "[anon:dalvik-main space]",
                    phase = "runtime-scan",
                    sample = "resident",
                    regionOffset = 100,
                    startupArgumentLike = false,
                ))),
            heapAssessment = LSPosedHeapAssessment(
                classification = LSPosedHeapClassification.RUNTIME_ONLY_RESIDUE,
                reasoning = "Startup clean; runtime positive without independent evidence.",
                heapSeverity = null,
            ),
            signals = emptyList(),
        )
        val model = mapper.map(report)
        assertEquals(DetectionSeverity.ALL_CLEAR, model.status.severity)
        assertEquals(DetectionSeverity.INFO, model.scanRows.single { it.label == "Native heap" }.status.severity)
        assertTrue(model.scanRows.single { it.label == "Native heap" }.detail.orEmpty()
            .contains("org.lsposed.example_manager"))
        val assessmentRow = model.scanRows.single { it.label == "Heap assessment" }
        assertEquals(DetectionSeverity.INFO, assessmentRow.status.severity)
        assertEquals("Runtime-only residue", assessmentRow.value)
        assertEquals("No LSPosed/Xposed runtime signal", model.verdict)
        assertEquals(0, report.warningSignalCount)
    }

    @Test
    fun `independent danger remains danger but does not promote runtime only heap`() {
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            nativeHeapHitCount = 1,
            runtimeHeap = LSPosedHeapSample(captured = true, available = true, hitCount = 1, scannedRegions = 4),
            heapAssessment = LSPosedHeapAssessment(
                classification = LSPosedHeapClassification.CORROBORATED_RUNTIME,
                heapSeverity = null,
                supportingSignalIds = listOf("native_maps_0"),
            ),
            signals = listOf(
                LSPosedSignal(
                    id = "native_maps_0",
                    probe = LSPosedProbe.NATIVE_TRACE,
                    label = "Native maps",
                    value = "Mapped",
                    group = LSPosedSignalGroup.NATIVE,
                    severity = LSPosedSignalSeverity.DANGER,
                    detail = "independent mapping",
                )
            ),
        )
        val model = mapper.map(report)
        assertEquals(DetectionSeverity.DANGER, model.status.severity)
        assertEquals(DetectionSeverity.INFO, model.scanRows.single { it.label == "Native heap" }.status.severity)
        assertEquals(DetectionSeverity.INFO, model.scanRows.single { it.label == "Heap assessment" }.status.severity)
        assertEquals(1, report.dangerSignalCount)
        assertEquals(0, report.warningSignalCount)
    }

    @Test
    fun `early only residue remains warning even when runtime heap is clean`() {
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            packageVisibility = LSPosedPackageVisibility.FULL,
            nativeHeapHitCount = 0,
            nativeHeapScannedRegions = 4,
            earlyHeap = LSPosedHeapSample(
                captured = true,
                available = true,
                hitCount = 1,
                scannedRegions = 3,
                matches = listOf(
                    LSPosedHeapEvidence(
                        keyword = "org.lsposed",
                        identifier = "org.lsposed.example_zygote",
                        region = "[anon:dalvik-main space]",
                        phase = "early-native-activity",
                        sample = "head",
                        regionOffset = 64,
                        startupArgumentLike = true,
                    )
                ),
            ),
            runtimeHeap = LSPosedHeapSample(
                captured = true,
                available = true,
                hitCount = 0,
                scannedRegions = 4,
                coverageKnown = true,
                coverageComplete = true,
            ),
            heapAssessment = LSPosedHeapAssessment(
                classification = LSPosedHeapClassification.EARLY_ONLY_RESIDUE,
                reasoning = "Early residual bytes were not observed later.",
                heapSeverity = LSPosedSignalSeverity.WARNING,
            ),
            signals = listOf(LSPosedSignal(
                id = "native_heap_early",
                probe = LSPosedProbe.NATIVE_TRACE,
                label = "Early heap residual",
                value = "Residual",
                group = LSPosedSignalGroup.NATIVE,
                severity = LSPosedSignalSeverity.WARNING,
                detail = "startup heap",
            )),
        )
        val model = mapper.map(report)
        val early = model.scanRows.single { it.label == "Early heap" }
        val runtime = model.scanRows.single { it.label == "Native heap" }
        assertEquals("1/3", early.value)
        assertEquals(DetectionSeverity.WARNING, early.status.severity)
        assertTrue(early.detail.orEmpty().contains(
            "Complete candidate identifier: org.lsposed.example_zygote"))
        assertEquals("0/4", runtime.value)
        assertEquals(DetectionSeverity.ALL_CLEAR, runtime.status.severity)
        val assessment = model.scanRows.single { it.label == "Heap assessment" }
        assertEquals("Early-only residue", assessment.value)
        assertEquals(DetectionSeverity.WARNING, assessment.status.severity)
        assertEquals(0, report.dangerSignalCount)
        assertEquals(1, report.warningSignalCount)
        assertEquals(DetectionSeverity.WARNING, model.status.severity)
    }
}
