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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedHeapEvidenceEvaluatorTest {

    private fun match(
        identifier: String? = "org.lsposed.heap_positive_control",
        keyword: String = "org.lsposed",
        region: String = "[anon:dalvik-main space]",
    ) = LSPosedHeapEvidence(
        keyword = keyword,
        identifier = identifier,
        region = region,
        phase = "runtime-scan",
        sample = "head",
        regionOffset = 100,
        startupArgumentLike = true,
    )

    private fun sample(vararg matches: LSPosedHeapEvidence) = LSPosedHeapSample(
        captured = true,
        available = true,
        hitCount = matches.size,
        scannedRegions = 3,
        matches = matches.toList(),
        coverageKnown = true,
        coverageComplete = true,
    )

    private fun signal(probe: LSPosedProbe, severity: LSPosedSignalSeverity) = LSPosedSignal(
        id = if (probe == LSPosedProbe.NATIVE_TRACE) "native_maps_0" else "test_${probe.name}",
        probe = probe,
        label = "Evidence",
        value = "Detected",
        group = if (probe == LSPosedProbe.NATIVE_TRACE) LSPosedSignalGroup.NATIVE
        else LSPosedSignalGroup.RUNTIME,
        severity = severity,
        detail = "Independent test evidence",
    )

    @Test
    fun `matching startup and runtime strings without independent evidence stay review`() {
        val result = LSPosedHeapEvidenceEvaluator.evaluate(sample(match()), sample(match()), emptyList())
        assertEquals(LSPosedHeapClassification.POSSIBLE_INHERITED_RESIDUE, result.classification)
        assertEquals(LSPosedHeapConfidence.TEMPORAL, result.confidence)
        assertEquals(1, result.sharedSignatures.size)
        assertEquals(LSPosedSignalSeverity.WARNING, result.heapSeverity)
        assertTrue(result.supportingSignalIds.isEmpty())
    }

    @Test
    fun `runtime only with clean startup is diagnostic without a heap warning`() {
        val result = LSPosedHeapEvidenceEvaluator.evaluate(sample(), sample(match()), emptyList())
        assertEquals(LSPosedHeapClassification.RUNTIME_ONLY_RESIDUE, result.classification)
        assertEquals(null, result.heapSeverity)
    }

    @Test
    fun `different recorded identifiers cannot be treated as the same object`() {
        val result = LSPosedHeapEvidenceEvaluator.evaluate(
            sample(match(identifier = "org.lsposed.other_runtime_signature")),
            sample(match(identifier = "org.lsposed.heap_positive_control")),
            emptyList(),
        )
        assertEquals(LSPosedHeapClassification.MIXED_RESIDUE, result.classification)
        assertTrue(result.sharedSignatures.isEmpty())
        assertEquals(LSPosedSignalSeverity.WARNING, result.heapSeverity)
    }

    @Test
    fun `early hit becomes danger only with independent runtime corroboration`() {
        val nativeMaps = signal(LSPosedProbe.NATIVE_TRACE, LSPosedSignalSeverity.DANGER)
        val bridge = signal(LSPosedProbe.BRIDGE_FIELD, LSPosedSignalSeverity.DANGER)
        val positive = LSPosedHeapEvidenceEvaluator.evaluate(
            sample(match()), sample(match()), listOf(nativeMaps, bridge),
        )
        assertEquals(LSPosedHeapClassification.CORROBORATED_EARLY, positive.classification)
        assertEquals(LSPosedSignalSeverity.DANGER, positive.heapSeverity)
        assertEquals(2, positive.supportingSignalIds.size)
        val earlyOnly = LSPosedHeapEvidenceEvaluator.evaluate(
            sample(match()), sample(), listOf(nativeMaps),
        )
        assertEquals(LSPosedHeapClassification.CORROBORATED_EARLY, earlyOnly.classification)
        assertEquals(LSPosedSignalSeverity.DANGER, earlyOnly.heapSeverity)
        val noIndependent = LSPosedHeapEvidenceEvaluator.evaluate(sample(match()), sample(), emptyList())
        assertEquals(LSPosedHeapClassification.EARLY_ONLY_RESIDUE, noIndependent.classification)
        assertEquals(LSPosedSignalSeverity.WARNING, noIndependent.heapSeverity)
    }

    @Test
    fun `early positive survives unavailable runtime`() {
        val result = LSPosedHeapEvidenceEvaluator.evaluate(
            sample(match()), LSPosedHeapSample(), emptyList(),
        )
        assertEquals(LSPosedHeapClassification.EARLY_RESIDUE_RUNTIME_UNAVAILABLE, result.classification)
        assertEquals(LSPosedSignalSeverity.WARNING, result.heapSeverity)
    }

    @Test
    fun `strong independent evidence cannot promote runtime only heap observation`() {
        val maps = signal(LSPosedProbe.NATIVE_TRACE, LSPosedSignalSeverity.DANGER)
        val result = LSPosedHeapEvidenceEvaluator.evaluate(
            sample(), sample(match()), listOf(maps),
        )
        assertEquals(LSPosedHeapClassification.CORROBORATED_RUNTIME, result.classification)
        assertEquals(null, result.heapSeverity)
        assertEquals(listOf(maps.id), result.supportingSignalIds)
    }

    @Test
    fun `manager package logcat and weak signals never corroborate heap danger`() {
        val misleading = listOf(
            signal(LSPosedProbe.PACKAGE, LSPosedSignalSeverity.DANGER),
            signal(LSPosedProbe.LOGCAT, LSPosedSignalSeverity.DANGER),
            signal(LSPosedProbe.DIRTY_POLICY, LSPosedSignalSeverity.DANGER),
            signal(LSPosedProbe.BINDER, LSPosedSignalSeverity.DANGER),
            signal(LSPosedProbe.BRIDGE_FIELD, LSPosedSignalSeverity.WARNING),
        )
        val result = LSPosedHeapEvidenceEvaluator.evaluate(sample(), sample(match()), misleading)
        assertEquals(null, result.heapSeverity)
        assertTrue(result.supportingSignalIds.isEmpty())
        val early = LSPosedHeapEvidenceEvaluator.evaluate(sample(match()), sample(), misleading)
        assertEquals(LSPosedSignalSeverity.WARNING, early.heapSeverity)
        assertTrue(early.supportingSignalIds.isEmpty())
    }

    @Test
    fun `system-side binder responses cannot promote inherited early residue`() {
        val activity = signal(LSPosedProbe.BINDER, LSPosedSignalSeverity.DANGER)
            .copy(id = "binder_activity_bridge", group = LSPosedSignalGroup.BINDER)
        val serial = activity.copy(id = "binder_serial_bridge")
        val results = listOf(
            LSPosedHeapEvidenceEvaluator.evaluate(sample(match()), sample(), listOf(activity)),
            LSPosedHeapEvidenceEvaluator.evaluate(sample(match()), sample(match()), listOf(activity, serial)),
        )
        for (result in results) {
            assertEquals(LSPosedSignalSeverity.WARNING, result.heapSeverity)
            assertTrue(result.supportingSignalIds.isEmpty())
            assertFalse(result.classification == LSPosedHeapClassification.CORROBORATED_EARLY)
        }
    }

    @Test
    fun `native traces outside maps cannot corroborate heap`() {
        val maps = signal(LSPosedProbe.NATIVE_TRACE, LSPosedSignalSeverity.DANGER)
        val fakeMap = maps.copy(id = "native_heap_1")
        val wrongGroup = maps.copy(group = LSPosedSignalGroup.RUNTIME)
        val withHeapEvidence = maps.copy(heapEvidence = match())
        for (invalid in listOf(fakeMap, wrongGroup, withHeapEvidence)) {
            val assessment = LSPosedHeapEvidenceEvaluator.evaluate(sample(match()), sample(), listOf(invalid))
            assertEquals(LSPosedSignalSeverity.WARNING, assessment.heapSeverity)
            assertTrue(assessment.supportingSignalIds.isEmpty())
        }
        val corroborated = LSPosedHeapEvidenceEvaluator.evaluate(sample(match()), sample(), listOf(maps))
        assertEquals(LSPosedSignalSeverity.DANGER, corroborated.heapSeverity)
        assertEquals(listOf("native_maps_0"), corroborated.supportingSignalIds)
    }

    @Test
    fun `early absence or incomplete scan cannot be mistaken for early clean`() {
        val missing = LSPosedHeapEvidenceEvaluator.evaluate(
            LSPosedHeapSample(), sample(match()), emptyList(),
        )
        assertEquals(LSPosedHeapClassification.UNATTRIBUTED_RESIDUE, missing.classification)
        val incomplete = LSPosedHeapEvidenceEvaluator.evaluate(
            LSPosedHeapSample(captured = true, available = false),
            sample(match()), emptyList(),
        )
        assertEquals(LSPosedHeapClassification.UNATTRIBUTED_RESIDUE, incomplete.classification)
        assertEquals(null, incomplete.heapSeverity)
    }

    @Test
    fun `complete early scan can be clean without runtime diagnostic coverage`() {
        val missing = LSPosedHeapEvidenceEvaluator.evaluate(sample(), LSPosedHeapSample(), emptyList())
        assertEquals(LSPosedHeapClassification.NO_EARLY_RESIDUE, missing.classification)
        assertEquals(null, missing.heapSeverity)
        assertTrue(missing.reasoning.contains("startup scan"))
        val clean = LSPosedHeapEvidenceEvaluator.evaluate(sample(), sample(), emptyList())
        assertEquals(LSPosedHeapClassification.NO_EARLY_RESIDUE, clean.classification)
        assertEquals(null, clean.heapSeverity)
    }

    @Test
    fun `clean hits with an exhausted page budget never claim complete heap coverage`() {
        val limited = sample().copy(
            readBytes = 32L * 1024 * 1024,
            residentBytes = 48L * 1024 * 1024,
            coverageComplete = false,
            budgetExhausted = true,
        )
        val outcome = LSPosedHeapEvidenceEvaluator.evaluate(limited, sample(), emptyList())
        assertEquals(LSPosedHeapClassification.LIMITED_COVERAGE, outcome.classification)
        assertEquals(null, outcome.heapSeverity)
        val complete = LSPosedHeapEvidenceEvaluator.evaluate(sample(), sample(), emptyList())
        assertEquals(LSPosedHeapClassification.NO_EARLY_RESIDUE, complete.classification)
    }

    @Test
    fun `early manager package names warn and independent strong evidence can upgrade to danger`() {
        val packageOnly = sample(match(identifier = "org.lsposed.example_manager"))
        val maps = signal(LSPosedProbe.NATIVE_TRACE, LSPosedSignalSeverity.DANGER)
        val warned = LSPosedHeapEvidenceEvaluator.evaluate(packageOnly, packageOnly, emptyList())
        assertEquals(LSPosedHeapClassification.POSSIBLE_INHERITED_RESIDUE, warned.classification)
        assertEquals(LSPosedSignalSeverity.WARNING, warned.heapSeverity)
        assertEquals(1, warned.sharedSignatures.size)
        val corroborated = LSPosedHeapEvidenceEvaluator.evaluate(packageOnly, packageOnly, listOf(maps))
        assertEquals(LSPosedHeapClassification.CORROBORATED_EARLY, corroborated.classification)
        assertEquals(LSPosedSignalSeverity.DANGER, corroborated.heapSeverity)
        val actualSignature = sample(match(identifier = "org.lsposed.heap_positive_control"))
        assertEquals(LSPosedSignalSeverity.WARNING,
            LSPosedHeapEvidenceEvaluator.evaluate(actualSignature, packageOnly, emptyList()).heapSeverity)
    }

    @Test
    fun `a bare early LSPosed keyword and manager identifier remain warning`() {
        val region = "[anon:dalvik-main space (region space)]"
        val raw = match(identifier = null, keyword = "lsposed", region = region)
        val packageName = match(identifier = "org.lsposed.example_manager", region = region)
        // Hits count matched regions, not the number of typed observations.
        val early = sample(raw, packageName).copy(hitCount = 1)
        val runtime = sample(packageName)
        val outcome = LSPosedHeapEvidenceEvaluator.evaluate(early, runtime, emptyList())
        assertEquals(LSPosedHeapClassification.POSSIBLE_INHERITED_RESIDUE, outcome.classification)
        assertEquals(LSPosedSignalSeverity.WARNING, outcome.heapSeverity)
        assertEquals(1, outcome.sharedSignatures.size)
        val actionable = sample(match(identifier = "org.lsposed.heap_positive_control")).copy(hitCount = 1)
        assertEquals(LSPosedSignalSeverity.WARNING,
            LSPosedHeapEvidenceEvaluator.evaluate(actionable, runtime, emptyList()).heapSeverity)
    }

    @Test
    fun `two synthetic early and runtime identifiers remain warning without corroboration`() {
        val region = "[anon:dalvik-main space (region space)]"
        val packageName = match(identifier = "org.lsposed.example_manager", region = region)
        val zygoteName = match(identifier = "org.lsposed.example_zygote", region = region)
        val early = sample(packageName, zygoteName).copy(hitCount = 1)
        val runtime = sample(packageName, zygoteName).copy(hitCount = 1)
        val assessment = LSPosedHeapEvidenceEvaluator.evaluate(early, runtime, emptyList())
        assertEquals(LSPosedHeapClassification.POSSIBLE_INHERITED_RESIDUE, assessment.classification)
        assertEquals(LSPosedSignalSeverity.WARNING, assessment.heapSeverity)
        assertEquals(2, assessment.sharedSignatures.size)
    }

    @Test
    fun `positive observation survives an incomplete runtime read`() {
        val partial = sample(match()).copy(available = false)
        val result = LSPosedHeapEvidenceEvaluator.evaluate(sample(match()), partial, emptyList())
        assertEquals(LSPosedHeapClassification.UNATTRIBUTED_RESIDUE, result.classification)
        assertEquals(LSPosedSignalSeverity.WARNING, result.heapSeverity)
    }

    @Test
    fun `two positive stages remain review without independent evidence despite partial metadata`() {
        val early = LSPosedHeapSample(
            captured = true, available = false, hitCount = 1, scannedRegions = 3,
        )
        val runtime = LSPosedHeapSample(
            captured = true, available = true, hitCount = 1, scannedRegions = 4,
        )
        val result = LSPosedHeapEvidenceEvaluator.evaluate(early, runtime, emptyList())
        assertEquals(LSPosedHeapClassification.UNATTRIBUTED_RESIDUE, result.classification)
        assertEquals(LSPosedSignalSeverity.WARNING, result.heapSeverity)
    }

    @Test
    fun `in-process strong evidence families corroborate early independently`() {
        for (probe in listOf(
            LSPosedProbe.CLASS,
            LSPosedProbe.BRIDGE_FIELD,
            LSPosedProbe.HOOK_CALLBACK,
            LSPosedProbe.NATIVE_TRACE,
        )) {
            val corroborator = signal(probe, LSPosedSignalSeverity.DANGER)
            val result = LSPosedHeapEvidenceEvaluator.evaluate(
                sample(match()), sample(), listOf(corroborator),
            )
            assertEquals(probe.name, LSPosedSignalSeverity.DANGER, result.heapSeverity)
            assertEquals(LSPosedHeapClassification.CORROBORATED_EARLY, result.classification)
            assertEquals(LSPosedHeapConfidence.INDEPENDENT, result.confidence)
            assertEquals(listOf(corroborator.id), result.supportingSignalIds)
        }
    }
}
