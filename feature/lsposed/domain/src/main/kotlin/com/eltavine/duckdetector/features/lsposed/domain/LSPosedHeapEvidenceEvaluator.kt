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

import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

/** Temporal correspondence is not proof of a shared Java object or Zygote provenance. */
enum class LSPosedHeapClassification(val label: String) {
    UNAVAILABLE("Runtime heap unavailable"),
    NO_EARLY_RESIDUE("No early heap residue"),
    LIMITED_COVERAGE("Heap coverage limited"),
    EARLY_ONLY_RESIDUE("Early-only residue"),
    EARLY_RESIDUE_RUNTIME_UNAVAILABLE("Early residue; runtime unavailable"),
    POSSIBLE_INHERITED_RESIDUE("Possible inherited residue"),
    MIXED_RESIDUE("Different early/runtime signatures"),
    RUNTIME_ONLY_RESIDUE("Runtime-only residue"),
    UNATTRIBUTED_RESIDUE("Unattributed runtime residue"),
    CORROBORATED_EARLY("Early residue with independent evidence"),
    CORROBORATED_RUNTIME("Runtime residue alongside independent evidence"),
}

enum class LSPosedHeapConfidence(val label: String) {
    LIMITED("Limited"),
    TEMPORAL("Temporal correlation"),
    INDEPENDENT("Separate runtime signal observed"),
}

data class LSPosedHeapSignature(
    val keyword: String,
    val identifier: String?,
    val region: String,
)

data class LSPosedHeapAssessment(
    val classification: LSPosedHeapClassification = LSPosedHeapClassification.UNAVAILABLE,
    val confidence: LSPosedHeapConfidence = LSPosedHeapConfidence.LIMITED,
    val sharedSignatures: List<LSPosedHeapSignature> = emptyList(),
    val supportingSignalIds: List<String> = emptyList(),
    val reasoning: String = "The two heap observations have not been evaluated.",
    /** Only Early Heap contributes to severity; Runtime Heap is diagnostic. */
    val heapSeverity: LSPosedSignalSeverity? = null,
    /** Localizable reasoning; canonical [reasoning] remains the English export. */
    val reasoningCopy: LSPosedText? = lsposedText(LSPosedCopyKey.SH_REASON_DEFAULT),
)

object LSPosedHeapEvidenceEvaluator {
    /**
     * Corroborators must describe this process, not remote Binder services.
     * Package, logcat, policy, Binder and heap-only signals cannot establish
     * the source of sampled bytes. Native corroboration is limited to Maps.
     */
    fun evaluate(
        early: LSPosedHeapSample,
        runtime: LSPosedHeapSample,
        independentSignals: List<LSPosedSignal>,
    ): LSPosedHeapAssessment {
        val earlyHit = early.captured && early.hitCount > 0
        val runtimeHit = runtime.captured && runtime.hitCount > 0
        val supportingIds = independentSignals.asSequence()
            .filter { it.severity == LSPosedSignalSeverity.DANGER }
            .filter {
                it.probe == LSPosedProbe.CLASS ||
                        it.probe == LSPosedProbe.BRIDGE_FIELD ||
                        it.probe == LSPosedProbe.HOOK_CALLBACK ||
                        (it.probe == LSPosedProbe.NATIVE_TRACE &&
                                it.group == LSPosedSignalGroup.NATIVE &&
                                it.id.startsWith("native_maps_") &&
                                it.heapEvidence == null)
            }
            .map { it.id }
            .distinct()
            .toList()
        val severity = when {
            earlyHit && supportingIds.isNotEmpty() -> LSPosedSignalSeverity.DANGER
            earlyHit -> LSPosedSignalSeverity.WARNING
            else -> null
        }

        val shared = if (early.captured && early.available && runtime.captured && runtime.available) {
            val earlySignatures = early.matches.map { it.signature() }.toSet()
            runtime.matches.map { it.signature() }.distinct().filter { it in earlySignatures }
        } else emptyList()

        if (runtimeHit) {
            if (supportingIds.isNotEmpty()) return LSPosedHeapAssessment(
                classification = if (earlyHit) LSPosedHeapClassification.CORROBORATED_EARLY
                else LSPosedHeapClassification.CORROBORATED_RUNTIME,
                confidence = LSPosedHeapConfidence.INDEPENDENT,
                sharedSignatures = shared,
                supportingSignalIds = supportingIds,
                reasoning = "Heap bytes were observed alongside a separate in-process runtime signal. " +
                        "This does not attribute the bytes to the framework. " +
                        "Only Early Heap contributes an alert; Runtime Heap is diagnostic only.",
                reasoningCopy = lsposedText(LSPosedCopyKey.SH_REASON_CORROBORATED),
                heapSeverity = severity,
            )
            val bothComparable = early.captured && early.available && runtime.available
            val classification = when {
                !bothComparable -> LSPosedHeapClassification.UNATTRIBUTED_RESIDUE
                early.hitCount == 0 -> LSPosedHeapClassification.RUNTIME_ONLY_RESIDUE
                shared.isNotEmpty() -> LSPosedHeapClassification.POSSIBLE_INHERITED_RESIDUE
                early.matches.isNotEmpty() && runtime.matches.isNotEmpty() ->
                    LSPosedHeapClassification.MIXED_RESIDUE
                else -> LSPosedHeapClassification.UNATTRIBUTED_RESIDUE
            }
            // Two observations of the same inherited bytes are not independent
            // corroboration; retain WARNING when both phases hit without it.
            return LSPosedHeapAssessment(
                classification = classification,
                confidence = if (shared.isEmpty()) LSPosedHeapConfidence.LIMITED
                else LSPosedHeapConfidence.TEMPORAL,
                sharedSignatures = shared,
                reasoning = when (classification) {
                    LSPosedHeapClassification.POSSIBLE_INHERITED_RESIDUE ->
                        "A matching keyword/identifier/region signature was already seen at startup. " +
                                "This may be inherited residue, but is not proof of Zygote origin or the same object."
                    LSPosedHeapClassification.RUNTIME_ONLY_RESIDUE ->
                        "The startup scan did not observe that keyword, but diagnostic runtime bytes matched. " +
                                "Later initialization, earlier scan self-contamination, or injection remain possible; " +
                                "runtime bytes do not raise Heap severity."
                    LSPosedHeapClassification.MIXED_RESIDUE ->
                        "Startup and runtime bytes matched different recorded signatures. " +
                                "Neither observation establishes their source."
                    else ->
                        "The observations cannot be matched reliably, or a scan had limited coverage. " +
                                "An isolated heap keyword is not proof of a live hook."
                },
                reasoningCopy = when (classification) {
                    LSPosedHeapClassification.POSSIBLE_INHERITED_RESIDUE ->
                        lsposedText(LSPosedCopyKey.SH_REASON_INHERITED)
                    LSPosedHeapClassification.RUNTIME_ONLY_RESIDUE ->
                        lsposedText(LSPosedCopyKey.SH_REASON_RUNTIME_ONLY)
                    LSPosedHeapClassification.MIXED_RESIDUE ->
                        lsposedText(LSPosedCopyKey.SH_REASON_MIXED)
                    else -> lsposedText(LSPosedCopyKey.SH_REASON_UNATTRIBUTED)
                },
                heapSeverity = severity,
            )
        }

        if (earlyHit) return LSPosedHeapAssessment(
            classification = if (supportingIds.isNotEmpty())
                LSPosedHeapClassification.CORROBORATED_EARLY
            else if (runtime.captured && runtime.available)
                LSPosedHeapClassification.EARLY_ONLY_RESIDUE
            else LSPosedHeapClassification.EARLY_RESIDUE_RUNTIME_UNAVAILABLE,
            confidence = if (supportingIds.isNotEmpty()) LSPosedHeapConfidence.INDEPENDENT
            else LSPosedHeapConfidence.LIMITED,
            supportingSignalIds = supportingIds,
            reasoning = (if (runtime.captured && runtime.available)
                "A keyword was present in the startup capture but not in the runtime scan. " +
                        "Early Heap is the primary observation; Zygote inheritance remains possible."
            else "A startup keyword was observed, while the runtime scan was unavailable. " +
                    "Missing runtime coverage does not invalidate a positive early capture.") +
                    if (supportingIds.isNotEmpty())
                        " Independent runtime evidence also matched." else
                        " Without independent corroboration, the early keyword remains a warning.",
            reasoningCopy = when {
                runtime.captured && runtime.available && supportingIds.isNotEmpty() ->
                    lsposedText(LSPosedCopyKey.SH_REASON_EARLY_RUNTIME_CORROBORATED)
                runtime.captured && runtime.available ->
                    lsposedText(LSPosedCopyKey.SH_REASON_EARLY_RUNTIME)
                supportingIds.isNotEmpty() ->
                    lsposedText(LSPosedCopyKey.SH_REASON_EARLY_NO_RUNTIME_CORROBORATED)
                else -> lsposedText(LSPosedCopyKey.SH_REASON_EARLY_NO_RUNTIME)
            },
            heapSeverity = severity,
        )
        if (!early.captured || !early.available ||
                !early.coverageKnown || !early.coverageComplete) {
            return LSPosedHeapAssessment(
                classification = LSPosedHeapClassification.LIMITED_COVERAGE,
                reasoning = "No Early Heap keyword was observed, " +
                        "but the startup scan does not cover every eligible resident page. " +
                        "Nonresident pages are never counted as scanned.",
                reasoningCopy = lsposedText(LSPosedCopyKey.SH_REASON_LIMITED),
            )
        }
        return LSPosedHeapAssessment(
            classification = LSPosedHeapClassification.NO_EARLY_RESIDUE,
            reasoning = "The startup scan found no keyword in the sampled resident pages " +
                    "or bounded legacy windows. Diagnostic Runtime Heap does not contribute " +
                    "to the verdict; nonresident pages and unmapped objects were not exhaustively inspected.",
            reasoningCopy = lsposedText(LSPosedCopyKey.SH_REASON_NO_EARLY),
        )
    }

    private fun LSPosedHeapEvidence.signature() = LSPosedHeapSignature(
        keyword = keyword.lowercase(),
        identifier = identifier?.lowercase(),
        region = region.lowercase(),
    )
}
