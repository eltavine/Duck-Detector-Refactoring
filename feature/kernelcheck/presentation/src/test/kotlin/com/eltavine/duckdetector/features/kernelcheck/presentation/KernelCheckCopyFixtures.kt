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

import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCveDetail
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCvePatchState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCpuObservationDetail
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCpuObservationState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckDivergenceExplanation
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFinding
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingKind
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingSemantics
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingSeverity
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckIdentityDivergence
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethod
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodCopy
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodDetailCopy
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodOutcome
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodResult
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodSummaryCopy
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckProbeDetail
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckReport
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckStage
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelIdentityField
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelIdentityRead
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelIdentitySurface

internal fun kcFinding(
    kind: KernelCheckFindingKind,
    label: String = "raw-label-${kind.name.lowercase()}",
    value: String = "raw-value-${kind.name.lowercase()}",
    detail: String? = "raw-detail-${kind.name.lowercase()}",
    severity: KernelCheckFindingSeverity = KernelCheckFindingSeverity.HARD,
    semantics: KernelCheckFindingSemantics? = null,
): KernelCheckFinding = KernelCheckFinding(
    kind = kind,
    label = label,
    value = value,
    detail = detail,
    severity = severity,
    semantics = semantics,
)

internal fun kcDivergence(
    field: KernelIdentityField,
    explanation: KernelCheckDivergenceExplanation,
    rawLines: List<String> = listOf("uname() syscall = raw-release", "/proc/sys/kernel/osrelease = other-release"),
): KernelCheckIdentityDivergence = KernelCheckIdentityDivergence(
    field = field,
    rawReadLines = rawLines,
    explanation = explanation,
)

internal fun kcMethodResult(
    method: KernelCheckMethod = KernelCheckMethod.EMOJI_SCAN,
    summary: String = "canonical summary",
    outcome: KernelCheckMethodOutcome = KernelCheckMethodOutcome.CLEAN,
    detail: String? = null,
    copy: KernelCheckMethodCopy? = null,
): KernelCheckMethodResult = KernelCheckMethodResult(
    method = method,
    summary = summary,
    outcome = outcome,
    detail = detail,
    copy = copy,
)

internal fun kcReadyReport(
    stage: KernelCheckStage = KernelCheckStage.READY,
    unameOutput: String = "Linux version raw-uname",
    procVersion: String = "Linux version raw-proc",
    procCmdline: String = "console=ttyS0 raw_cmdline",
    dangerFindings: List<KernelCheckFinding> = emptyList(),
    infoFindings: List<KernelCheckFinding> = emptyList(),
    suspiciousCmdline: Boolean = false,
    kptrExposed: Boolean = false,
    cvePatchState: KernelCheckCvePatchState = KernelCheckCvePatchState.PATCHED,
    cvePatchDetail: String? = null,
    cveDetailCopy: KernelCheckCveDetail? = null,
    nativeAvailable: Boolean = true,
    checkedKeywordCount: Int = 17,
    checkedCmdlineRuleCount: Int = 9,
    methods: List<KernelCheckMethodResult> = emptyList(),
    identityReads: List<KernelIdentityRead> = emptyList(),
    errorMessage: String? = null,
): KernelCheckReport = KernelCheckReport(
    stage = stage,
    unameOutput = unameOutput,
    procVersion = procVersion,
    procCmdline = procCmdline,
    dangerFindings = dangerFindings,
    infoFindings = infoFindings,
    suspiciousCmdline = suspiciousCmdline,
    kptrExposed = kptrExposed,
    cvePatchState = cvePatchState,
    cvePatchDetail = cvePatchDetail,
    nativeAvailable = nativeAvailable,
    checkedKeywordCount = checkedKeywordCount,
    checkedCmdlineRuleCount = checkedCmdlineRuleCount,
    methods = methods,
    identityReads = identityReads,
    errorMessage = errorMessage,
    cveDetailCopy = cveDetailCopy,
)

internal fun kcRead(
    field: KernelIdentityField,
    surface: KernelIdentitySurface,
    value: String,
    label: String = "raw-read-source-${field.name}-${surface.name}",
): KernelIdentityRead = KernelIdentityRead(
    field = field,
    label = label,
    surface = surface,
    value = value,
)

internal fun kcCpuObservationDetails(): List<KernelCheckCpuObservationDetail> = listOf(
    KernelCheckCpuObservationDetail(
        cpu = 0,
        cachedMidr = "0x410fd034",
        cachedSource = "raw-cached-source",
        mrsMidr = "0x410fd034",
        state = KernelCheckCpuObservationState.Consistent,
    ),
    KernelCheckCpuObservationDetail(
        cpu = 1,
        cachedMidr = "0x410fd034",
        cachedSource = "raw-cached-source",
        mrsMidr = "0x410fd080",
        state = KernelCheckCpuObservationState.Mismatch,
    ),
    KernelCheckCpuObservationDetail(
        cpu = 2,
        cachedMidr = null,
        cachedSource = "raw-unavailable-source",
        mrsMidr = "0x410fd034",
        state = KernelCheckCpuObservationState.CachedMidrUnavailable,
    ),
    KernelCheckCpuObservationDetail(
        cpu = 3,
        cachedMidr = "0x410fd034",
        cachedSource = "raw-cached-source",
        mrsMidr = "0x410fd034",
        state = KernelCheckCpuObservationState.AffinityFailed,
    ),
    KernelCheckCpuObservationDetail(
        cpu = 4,
        cachedMidr = "0x410fd034",
        cachedSource = "raw-cached-source",
        mrsMidr = "0x410fd034",
        state = KernelCheckCpuObservationState.MrsNotConfirmed(readsOffCpu = 2),
    ),
    KernelCheckCpuObservationDetail(
        cpu = 5,
        cachedMidr = "0x410fd034",
        cachedSource = "raw-cached-source",
        mrsMidr = "0x410fd034",
        state = KernelCheckCpuObservationState.MrsUnstable,
    ),
    KernelCheckCpuObservationDetail(
        cpu = 6,
        cachedMidr = "0x410fd034",
        cachedSource = "raw-cached-source",
        mrsMidr = null,
        state = KernelCheckCpuObservationState.MrsUnavailable,
    ),
)

internal fun kcCveDetailCoverageMethods(): List<KernelCheckMethodResult> {
    fun detail(detail: KernelCheckMethodDetailCopy) = KernelCheckMethodCopy(detail = detail)
    fun cve(detail: KernelCheckCveDetail) = detail(KernelCheckMethodDetailCopy.CveDetail(detail))
    val supported = KernelCheckMethodOutcome.SUPPORT
    return listOf(
        kcMethodResult(summary = "raw summary only"),
        kcMethodResult(summary = "raw summary with detail", detail = "raw method detail"),
        kcMethodResult(method = KernelCheckMethod.EMOJI_SCAN, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.Clean)),
        kcMethodResult(method = KernelCheckMethod.CMDLINE_CHECK, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.Normal), outcome = KernelCheckMethodOutcome.DETECTED),
        kcMethodResult(method = KernelCheckMethod.KPTR_RESTRICT, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.Ok)),
        kcMethodResult(method = KernelCheckMethod.NATIVE_LIBRARY, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.Loaded)),
        kcMethodResult(method = KernelCheckMethod.NATIVE_LIBRARY, outcome = supported, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.Unavailable)),
        kcMethodResult(method = KernelCheckMethod.KPTR_RESTRICT, outcome = KernelCheckMethodOutcome.INFO, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.Exposed)),
        kcMethodResult(method = KernelCheckMethod.ARM64_CPU_IDENTITY, outcome = supported, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.UnsupportedAbi, KernelCheckMethodDetailCopy.Arm64UnsupportedAbi)),
        kcMethodResult(method = KernelCheckMethod.ARM64_CPU_IDENTITY, outcome = supported, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.AffinityUnavailable, KernelCheckMethodDetailCopy.Arm64AffinityUnavailable)),
        kcMethodResult(method = KernelCheckMethod.ARM64_CPU_IDENTITY, outcome = supported, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.CpuidEmulationUnavailable, KernelCheckMethodDetailCopy.Arm64CpuidUnavailable(null))),
        kcMethodResult(method = KernelCheckMethod.ARM64_CPU_IDENTITY, outcome = supported, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.CpuidEmulationUnavailable, KernelCheckMethodDetailCopy.Arm64CpuidUnavailable("raw tail after newline\nsecond line"))),
        kcMethodResult(
            method = KernelCheckMethod.ARM64_CPU_IDENTITY,
            outcome = supported,
            copy = KernelCheckMethodCopy(
                KernelCheckMethodSummaryCopy.CpuidEmulationUnavailable,
                KernelCheckMethodDetailCopy.Arm64CpuidUnavailable(observations = kcCpuObservationDetails()),
            ),
        ),
        kcMethodResult(
            method = KernelCheckMethod.ARM64_CPU_IDENTITY,
            copy = KernelCheckMethodCopy(
                KernelCheckMethodSummaryCopy.CpuMismatch(2),
                KernelCheckMethodDetailCopy.Arm64CpuObservations(kcCpuObservationDetails()),
            ),
        ),
        kcMethodResult(method = KernelCheckMethod.IDENTITY_CONSISTENCY, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.ReadsAgree(2), KernelCheckMethodDetailCopy.NoIdentityPair)),
        kcMethodResult(method = KernelCheckMethod.ARM64_CPU_IDENTITY, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.CpuAgree(2), KernelCheckMethodDetailCopy.Arm64NoComparableCpu)),
        kcMethodResult(method = KernelCheckMethod.ARM64_CPU_IDENTITY, outcome = KernelCheckMethodOutcome.DETECTED, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.CpuMismatch(2))),
        kcMethodResult(method = KernelCheckMethod.ARM64_CPU_IDENTITY, outcome = supported, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.CpuPartial(1, 2))),
        kcMethodResult(method = KernelCheckMethod.IDENTITY_CONSISTENCY, outcome = KernelCheckMethodOutcome.DETECTED, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.IdentityDiverged(listOf(KernelIdentityField.RELEASE)))),
        kcMethodResult(method = KernelCheckMethod.IDENTITY_CONSISTENCY, outcome = KernelCheckMethodOutcome.DETECTED, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.IdentityDiverged(listOf(KernelIdentityField.RELEASE, KernelIdentityField.BUILD_VERSION)))),
        kcMethodResult(method = KernelCheckMethod.CMDLINE_CHECK, outcome = KernelCheckMethodOutcome.DETECTED, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.Hits(3))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = KernelCheckMethodOutcome.INFO, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.CveState(KernelCheckCvePatchState.UNPATCHED))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = KernelCheckMethodOutcome.INFO, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.CveState(KernelCheckCvePatchState.PARTIALLY_PATCHED))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.CveState(KernelCheckCvePatchState.PATCHED))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = supported, copy = KernelCheckMethodCopy(KernelCheckMethodSummaryCopy.CveState(KernelCheckCvePatchState.INCONCLUSIVE))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = KernelCheckMethodOutcome.INFO, copy = cve(KernelCheckCveDetail.Unpatched("Soft Hyphen", "U+00AD"))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = KernelCheckMethodOutcome.INFO, copy = cve(KernelCheckCveDetail.PartiallyPatched("Combining Grapheme Joiner", "U+034F"))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, copy = cve(KernelCheckCveDetail.Patched(7))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = supported, copy = cve(KernelCheckCveDetail.InconclusiveMixed)),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = supported, copy = cve(KernelCheckCveDetail.ZwcInconclusive(null))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = supported, copy = cve(KernelCheckCveDetail.ZwcInconclusive(KernelCheckProbeDetail.BasePathListable))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = KernelCheckMethodOutcome.INFO, copy = cve(KernelCheckCveDetail.ZwcInconclusive(KernelCheckProbeDetail.Bypassed("Zero Width Joiner")))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, copy = cve(KernelCheckCveDetail.ZwcInconclusive(KernelCheckProbeDetail.Blocked("Word Joiner")))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = supported, copy = cve(KernelCheckCveDetail.ZwcInconclusive(KernelCheckProbeDetail.CouldNotExecute("Mongolian Vowel Separator")))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = supported, copy = cve(KernelCheckCveDetail.OtherProbeInconclusive(null))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = supported, copy = cve(KernelCheckCveDetail.OtherProbeInconclusive(KernelCheckProbeDetail.CouldNotExecute("Byte Order Mark")))),
        kcMethodResult(method = KernelCheckMethod.CVE_PATCH_CHECK, outcome = supported, copy = cve(KernelCheckCveDetail.InsufficientEvidence)),
        kcMethodResult(
            method = KernelCheckMethod.EMOJI_SCAN,
            outcome = KernelCheckMethodOutcome.DETECTED,
            copy = KernelCheckMethodCopy(
                KernelCheckMethodSummaryCopy.Hits(2),
                KernelCheckMethodDetailCopy.FindingTemplate(
                    kcFinding(KernelCheckFindingKind.EMOJI, semantics = KernelCheckFindingSemantics()),
                ),
            ),
        ),
        kcMethodResult(
            method = KernelCheckMethod.EMOJI_SCAN,
            detail = "raw fallback result detail",
            copy = KernelCheckMethodCopy(
                detail = KernelCheckMethodDetailCopy.FindingTemplate(
                    kcFinding(KernelCheckFindingKind.EMOJI, detail = null, semantics = KernelCheckFindingSemantics()),
                ),
            ),
        ),
    )
}
