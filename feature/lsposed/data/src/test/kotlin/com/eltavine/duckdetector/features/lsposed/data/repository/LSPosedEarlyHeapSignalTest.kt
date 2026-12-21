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

package com.eltavine.duckdetector.features.lsposed.data.repository

import com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeHeapSample
import com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeSnapshot
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapEvidence
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapEvidenceEvaluator
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedEarlyHeapSignalTest {
    private val match = LSPosedHeapEvidence(
        keyword = "org.lsposed",
        identifier = "org.lsposed.heap_positive_control",
        region = "[anon:dalvik-main space]",
        phase = "early-native-activity",
        sample = "head",
        regionOffset = 128,
        startupArgumentLike = true,
    )

    @Test
    fun `clean detection requires complete early coverage regardless of runtime diagnostics`() {
        val early = LSPosedNativeHeapSample(
            captured = true, available = true, coverageKnown = true, coverageComplete = true,
        )
        val runtimeClean = LSPosedNativeSnapshot(
            available = true,
            heapAvailable = true,
            heapCoverageKnown = true,
            heapCoverageComplete = true,
            runtimeHeapCaptured = true,
            earlyHeap = early,
        )
        assertTrue(runtimeClean.hasCompleteEarlyHeapCoverage())
        assertTrue(runtimeClean.copy(heapAvailable = false).hasCompleteEarlyHeapCoverage())
        assertTrue(runtimeClean.copy(runtimeHeapCaptured = false).hasCompleteEarlyHeapCoverage())
        assertTrue(runtimeClean.copy(heapCoverageComplete = false).hasCompleteEarlyHeapCoverage())
        assertFalse(runtimeClean.copy(earlyHeap = early.copy(coverageComplete = false))
            .hasCompleteEarlyHeapCoverage())
        assertFalse(runtimeClean.copy(earlyHeap = early.copy(captured = false))
            .hasCompleteEarlyHeapCoverage())
    }

    @Test
    fun `early positive produces review without a runtime trace`() {
        val early = LSPosedHeapSample(
            captured = true,
            available = true,
            hitCount = 1,
            scannedRegions = 3,
            matches = listOf(match),
        )
        val runtime = LSPosedHeapSample(captured = true, available = true, scannedRegions = 4)
        val assessment = LSPosedHeapEvidenceEvaluator.evaluate(early, runtime, emptyList())
        val signal = buildEarlyHeapSignal(early, assessment)
        assertNotNull(signal)
        assertEquals(LSPosedSignalSeverity.WARNING, signal!!.severity)
        assertEquals("native_heap_early", signal.id)
        assertEquals(match, signal.heapEvidence)
        assertEquals("org.lsposed.heap_positive_control", signal.value)
        assertTrue(signal.detail.contains("完整候选标识: org.lsposed.heap_positive_control"))
    }

    @Test
    fun `keyword only includes surrounding token without changing severity`() {
        val early = LSPosedHeapSample(
            captured = true, available = true, hitCount = 1, scannedRegions = 4,
            matches = listOf(match.copy(keyword = "lsposed", identifier = null,
                surroundingToken = "io.github.lsposed.disableflagsecure")),
        )
        val assessment = LSPosedHeapEvidenceEvaluator.evaluate(early, LSPosedHeapSample(), emptyList())
        val signal = buildEarlyHeapSignal(early, assessment)!!
        assertEquals(LSPosedSignalSeverity.WARNING, signal.severity)
        assertTrue(signal.detail.contains("Contiguous token (diagnostic only): io.github.lsposed.disableflagsecure"))
    }

    @Test
    fun `early missing or clean does not produce a danger signal`() {
        val missing = LSPosedHeapSample()
        val clean = LSPosedHeapSample(captured = true, available = true, scannedRegions = 3)
        assertNull(buildEarlyHeapSignal(missing, LSPosedHeapEvidenceEvaluator.evaluate(missing, clean, emptyList())))
        assertNull(buildEarlyHeapSignal(clean, LSPosedHeapEvidenceEvaluator.evaluate(clean, clean, emptyList())))
    }

    @Test
    fun `partially available early positive still retains its observation`() {
        val partial = LSPosedHeapSample(captured = true, available = false, hitCount = 1, scannedRegions = 1)
        val assessment = LSPosedHeapEvidenceEvaluator.evaluate(partial, LSPosedHeapSample(), emptyList())
        val signal = buildEarlyHeapSignal(partial, assessment)
        assertEquals(LSPosedSignalSeverity.WARNING, signal?.severity)
        assertEquals(null, signal?.heapEvidence)
        assertTrue(signal!!.detail.contains("1 region(s) matched"))
    }

    @Test
    fun `early signal upgrades when an independent strong probe corroborates it`() {
        val early = LSPosedHeapSample(captured = true, available = true, hitCount = 1, matches = listOf(match))
        val bridge = com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal(
            id = "bridge_1",
            probe = com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe.BRIDGE_FIELD,
            label = "Bridge field",
            value = "Detected",
            group = com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup.RUNTIME,
            severity = LSPosedSignalSeverity.DANGER,
            detail = "independent bridge state",
        )
        val assessment = LSPosedHeapEvidenceEvaluator.evaluate(early, LSPosedHeapSample(), listOf(bridge))
        val signal = buildEarlyHeapSignal(early, assessment)
        assertEquals(LSPosedSignalSeverity.DANGER, signal?.severity)
        assertTrue(signal!!.detail.contains("Early residue with independent evidence"))
    }
}
