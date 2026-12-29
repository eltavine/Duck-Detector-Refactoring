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

package com.eltavine.duckdetector.features.kernelcheck.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCpuObservationState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCveDetail
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCvePatchState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingKind
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingSemantics
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethod
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodCopy
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodDetailCopy
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodOutcome
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodSummaryCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.KernelCheckCardCopyMapper
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.KernelCheckCopyKey
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.cpuObservationCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.findingDetailLines
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.findingLabelCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.findingValueCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcCount
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcMessage
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcNested
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcPlural
import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.kcRaw
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class KernelCheckRuntimeDiagnosticsCopyTest {
    private val mapper = KernelCheckCardCopyMapper()

    @Test
    fun cpuObservationStatesMapToOwnedCopyAndKeepRegisterValuesRaw() {
        val cases = listOf(
            KernelCheckCpuObservationState.AffinityFailed to
                KernelCheckCopyKey.CPU_OBSERVATION_AFFINITY_FAILED,
            KernelCheckCpuObservationState.CachedMidrUnavailable to
                KernelCheckCopyKey.CPU_OBSERVATION_CACHED_MIDR_UNAVAILABLE,
            KernelCheckCpuObservationState.MrsNotConfirmed(readsOffCpu = 2) to
                KernelCheckCopyKey.CPU_OBSERVATION_MRS_NOT_CONFIRMED,
            KernelCheckCpuObservationState.MrsUnstable to
                KernelCheckCopyKey.CPU_OBSERVATION_MRS_UNSTABLE,
            KernelCheckCpuObservationState.MrsUnavailable to
                KernelCheckCopyKey.CPU_OBSERVATION_MRS_UNAVAILABLE,
            KernelCheckCpuObservationState.Consistent to
                KernelCheckCopyKey.CPU_OBSERVATION_CONSISTENT,
            KernelCheckCpuObservationState.Mismatch to
                KernelCheckCopyKey.CPU_OBSERVATION_MISMATCH,
        )
        val observations = kcCpuObservationDetails()
        assertEquals(cases.map { it.first }.toSet(), observations.map { it.state }.toSet())

        cases.forEach { (state, expectedKey) ->
            val observation = observations.single { it.state == state }
            val copy = cpuObservationCopy(observation) as UiText.Message
            val expectedArgs = mutableListOf<TextArg>(
                kcRaw(observation.cpu.toString()),
                observation.cachedMidr?.let(::kcRaw) ?: kcNested(kcMessage(KernelCheckCopyKey.STATE_NA)),
                kcRaw(observation.cachedSource),
                observation.mrsMidr?.let(::kcRaw) ?: kcNested(kcMessage(KernelCheckCopyKey.STATE_NA)),
            )
            if (state is KernelCheckCpuObservationState.MrsNotConfirmed) {
                expectedArgs += kcCount(state.readsOffCpu)
            }
            assertEquals(expectedKey, copy.key)
            assertEquals(expectedArgs, copy.args)
        }

        val cachedMissing = observations.single {
            it.state == KernelCheckCpuObservationState.CachedMidrUnavailable
        }
        assertEquals(
            kcNested(kcMessage(KernelCheckCopyKey.STATE_NA)),
            (cpuObservationCopy(cachedMissing) as UiText.Message).args[1],
        )
        val mrsMissing = observations.single { it.state == KernelCheckCpuObservationState.MrsUnavailable }
        assertEquals(
            kcNested(kcMessage(KernelCheckCopyKey.STATE_NA)),
            (cpuObservationCopy(mrsMissing) as UiText.Message).args[3],
        )
    }

    @Test
    fun cpuMismatchFindingMapsAllObservationLinesAndKeepsRawFallback() {
        val observations = kcCpuObservationDetails()
        val rawDetail = "raw canonical observation lines"
        val finding = kcFinding(
            kind = KernelCheckFindingKind.ARM64_CPU_IDENTITY_MISMATCH,
            value = "7 core mismatch(es)",
            detail = rawDetail,
            semantics = KernelCheckFindingSemantics(
                count = observations.size,
                cpuObservations = observations,
            ),
        )
        val expectedLines = observations.map(::cpuObservationCopy)

        assertEquals(expectedLines, findingDetailLines(finding))
        assertEquals(7, findingDetailLines(finding).size)
        assertEquals(kcPlural(KernelCheckCopyKey.ARM64_MISMATCH_VALUE, 7, kcCount(7)), findingValueCopy(finding))
        assertEquals(kcMessage(KernelCheckCopyKey.LABEL_ARM64_CPU_IDENTITY), findingLabelCopy(finding))

        val withoutObservations = finding.copy(semantics = KernelCheckFindingSemantics(count = 7))
        assertEquals(listOf(UiText.Literal(rawDetail)), findingDetailLines(withoutObservations))
        assertEquals(
            kcPlural(KernelCheckCopyKey.ARM64_MISMATCH_VALUE, 7, kcCount(7)),
            findingValueCopy(withoutObservations),
        )
        assertTrue(findingDetailLines(finding.copy(detail = null)).isEmpty())
    }

    @Test
    fun arm64MethodRowsRenderTypedObservationsAndRetainOnlyRawTailFallback() {
        val observations = kcCpuObservationDetails()
        val base = kcMessage(KernelCheckCopyKey.DETAIL_ARM64_CPUID_UNAVAILABLE)
        fun cpuid(
            summary: String,
            detail: String,
            methodDetail: KernelCheckMethodDetailCopy,
        ) = kcMethodResult(
            method = KernelCheckMethod.ARM64_CPU_IDENTITY,
            summary = summary,
            outcome = KernelCheckMethodOutcome.SUPPORT,
            detail = detail,
            copy = KernelCheckMethodCopy(
                KernelCheckMethodSummaryCopy.CpuidEmulationUnavailable,
                methodDetail,
            ),
        )
        val report = kcReadyReport(
            methods = listOf(
                cpuid(
                    summary = "raw summary with typed observations",
                    detail = "raw canonical detail with typed observations",
                    methodDetail = KernelCheckMethodDetailCopy.Arm64CpuidUnavailable(
                        rawTail = "ignored raw tail when observations exist",
                        observations = observations,
                    ),
                ),
                kcMethodResult(
                    method = KernelCheckMethod.ARM64_CPU_IDENTITY,
                    summary = "raw mismatch summary",
                    outcome = KernelCheckMethodOutcome.DETECTED,
                    detail = "raw canonical mismatch detail",
                    copy = KernelCheckMethodCopy(
                        KernelCheckMethodSummaryCopy.CpuMismatch(7),
                        KernelCheckMethodDetailCopy.Arm64CpuObservations(observations),
                    ),
                ),
                cpuid(
                    summary = "raw cpuid tail summary",
                    detail = "raw canonical tail detail",
                    methodDetail = KernelCheckMethodDetailCopy.Arm64CpuidUnavailable(rawTail = "raw tail line"),
                ),
                cpuid(
                    summary = "raw cpuid no observation summary",
                    detail = "raw canonical no observation detail",
                    methodDetail = KernelCheckMethodDetailCopy.Arm64CpuidUnavailable(
                        rawTail = "raw tail line",
                        observations = emptyList(),
                    ),
                ),
            ),
        )

        val rows = mapper.map(report).methodRows
        assertEquals(4, rows.size)
        assertEquals(listOf(base) + observations.map(::cpuObservationCopy), rows[0].detail)
        assertEquals(kcMessage(KernelCheckCopyKey.METHOD_CPUID_UNAVAILABLE), rows[0].value)
        assertEquals(observations.map(::cpuObservationCopy), rows[1].detail)
        assertEquals(kcPlural(KernelCheckCopyKey.ARM64_MISMATCH_VALUE, 7, kcCount(7)), rows[1].value)
        val tail = listOf(
            kcMessage(
                KernelCheckCopyKey.CPU_RAW_TAIL,
                kcNested(base),
                kcRaw("raw tail line"),
            ),
        )
        assertEquals(tail, rows[2].detail)
        assertEquals(tail, rows[3].detail)
        assertTrue(
            rows.none { row ->
                row.detail.any { it is UiText.Literal && it.value.startsWith("raw canonical") }
            },
        )
    }

    @Test
    fun cveFindingUsesTypedPatchStateAndDetailAndKeepsRawFallback() {
        val findings = kcFinding(
            kind = KernelCheckFindingKind.CVE_PATCH_STATE,
            label = "CVE-2024-43093",
            value = "raw canonical patch state",
            detail = "raw canonical CVE probe evidence",
            semantics = KernelCheckFindingSemantics(
                cvePatchState = KernelCheckCvePatchState.UNPATCHED,
                cveDetail = KernelCheckCveDetail.Patched(7),
            ),
        )
        val stateKeys = mapOf(
            KernelCheckCvePatchState.UNPATCHED to KernelCheckCopyKey.STATE_UNPATCHED,
            KernelCheckCvePatchState.PARTIALLY_PATCHED to KernelCheckCopyKey.STATE_PARTIALLY_PATCHED,
            KernelCheckCvePatchState.PATCHED to KernelCheckCopyKey.STATE_PATCHED,
            KernelCheckCvePatchState.INCONCLUSIVE to KernelCheckCopyKey.STATE_INCONCLUSIVE,
        )
        for ((state, key) in stateKeys) {
            val typed = findings.copy(semantics = KernelCheckFindingSemantics(cvePatchState = state))
            assertEquals(kcMessage(key), findingValueCopy(typed))
        }

        assertEquals(kcMessage(KernelCheckCopyKey.STATE_UNPATCHED), findingValueCopy(findings))
        assertEquals(
            listOf(kcPlural(KernelCheckCopyKey.DETAIL_CVE_PATCHED, 7, kcCount(7))),
            findingDetailLines(findings),
        )
        assertEquals(UiText.Literal("CVE-2024-43093"), findingLabelCopy(findings))

        val rawValue = findings.copy(semantics = KernelCheckFindingSemantics(cveDetail = KernelCheckCveDetail.Patched(7)))
        assertEquals(UiText.Literal("raw canonical patch state"), findingValueCopy(rawValue))
        assertEquals(
            listOf(kcPlural(KernelCheckCopyKey.DETAIL_CVE_PATCHED, 7, kcCount(7))),
            findingDetailLines(rawValue),
        )
        val rawDetail = findings.copy(semantics = KernelCheckFindingSemantics(cvePatchState = KernelCheckCvePatchState.UNPATCHED))
        assertEquals(UiText.Literal("raw canonical CVE probe evidence"), findingDetailLines(rawDetail).single())
        val unpatchedEvidence = findings.copy(
            semantics = KernelCheckFindingSemantics(
                cveDetail = KernelCheckCveDetail.Unpatched("Soft Hyphen", "U+00AD"),
            ),
        )
        assertEquals(
            listOf(kcMessage(KernelCheckCopyKey.DETAIL_CVE_UNPATCHED, kcRaw("Soft Hyphen"), kcRaw("U+00AD"))),
            findingDetailLines(unpatchedEvidence),
        )
        assertTrue(findingDetailLines(findings.copy(detail = null)).isEmpty())
    }
}
