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

package com.eltavine.duckdetector.features.kernelcheck.domain

/**
 * Typed arguments collected alongside a finding's canonical English text.
 *
 * Presentation reads only these typed values together with the finding kind; canonical strings
 * stay untouched for reports and non-localized consumers. Absent semantics mean that only the
 * canonical text is available and it is rendered as a literal.
 */
data class KernelCheckFindingSemantics(
    val count: Int? = null,
    val args: List<String> = emptyList(),
    val rawDetail: Boolean = false,
    val identityDivergences: List<KernelCheckIdentityDivergence> = emptyList(),
    val cpuObservations: List<KernelCheckCpuObservationDetail> = emptyList(),
    val cvePatchState: KernelCheckCvePatchState? = null,
    val cveDetail: KernelCheckCveDetail? = null,
)

/**
 * One ARM64 CPU identity observation. Register values are kept in the exact form shown by the
 * canonical diagnostic, while [state] selects the localized fixed explanation.
 */
data class KernelCheckCpuObservationDetail(
    val cpu: Int,
    val cachedMidr: String?,
    val cachedSource: String,
    val mrsMidr: String?,
    val state: KernelCheckCpuObservationState,
)

sealed interface KernelCheckCpuObservationState {
    data object AffinityFailed : KernelCheckCpuObservationState
    data object CachedMidrUnavailable : KernelCheckCpuObservationState
    data class MrsNotConfirmed(val readsOffCpu: Int) : KernelCheckCpuObservationState
    data object MrsUnstable : KernelCheckCpuObservationState
    data object MrsUnavailable : KernelCheckCpuObservationState
    data object Consistent : KernelCheckCpuObservationState
    data object Mismatch : KernelCheckCpuObservationState
}

/** Typed explanation for one field whose reads disagree, plus the raw read lines behind it. */
data class KernelCheckIdentityDivergence(
    val field: KernelIdentityField,
    val rawReadLines: List<String>,
    val explanation: KernelCheckDivergenceExplanation,
)

enum class KernelCheckDivergenceExplanation {
    LIVE_SYSCALL_READS_DISAGREE,
    PROCFS_READS_DISAGREE,
    SYSCALL_VS_PROCFS,
    ZYGOTE_VS_SYSCALL,
    ZYGOTE_VS_PROCFS,
    OTHER_SOURCES_DISAGREE,
}

/** Localized form of the CVE-2024-43093 probe outcome. */
sealed interface KernelCheckCveDetail {
    data class Unpatched(val characterName: String, val codePoint: String) : KernelCheckCveDetail

    data class PartiallyPatched(
        val characterName: String,
        val codePoint: String,
    ) : KernelCheckCveDetail

    data class Patched(val blockedCount: Int) : KernelCheckCveDetail

    data object InconclusiveMixed : KernelCheckCveDetail

    data class ZwcInconclusive(
        val probeDetail: KernelCheckProbeDetail? = null,
    ) : KernelCheckCveDetail

    data class OtherProbeInconclusive(
        val probeDetail: KernelCheckProbeDetail? = null,
    ) : KernelCheckCveDetail

    data object InsufficientEvidence : KernelCheckCveDetail
}

/** Localized form of one bypass probe's explanatory sentence. */
sealed interface KernelCheckProbeDetail {
    data object BasePathListable : KernelCheckProbeDetail

    data class Bypassed(val characterName: String) : KernelCheckProbeDetail

    data class Blocked(val characterName: String) : KernelCheckProbeDetail

    data class CouldNotExecute(val characterName: String) : KernelCheckProbeDetail
}

/** Typed summary/detail semantics for one method result row. */
data class KernelCheckMethodCopy(
    val summary: KernelCheckMethodSummaryCopy? = null,
    val detail: KernelCheckMethodDetailCopy? = null,
)

sealed interface KernelCheckMethodSummaryCopy {
    data object Clean : KernelCheckMethodSummaryCopy
    data object Normal : KernelCheckMethodSummaryCopy
    data object Ok : KernelCheckMethodSummaryCopy
    data object Loaded : KernelCheckMethodSummaryCopy
    data object Unavailable : KernelCheckMethodSummaryCopy
    data object Exposed : KernelCheckMethodSummaryCopy
    data object UnsupportedAbi : KernelCheckMethodSummaryCopy
    data object AffinityUnavailable : KernelCheckMethodSummaryCopy
    data object CpuidEmulationUnavailable : KernelCheckMethodSummaryCopy
    data class ReadsAgree(val count: Int) : KernelCheckMethodSummaryCopy
    data class CpuAgree(val count: Int) : KernelCheckMethodSummaryCopy
    data class CpuMismatch(val count: Int) : KernelCheckMethodSummaryCopy
    data class CpuPartial(val comparable: Int, val total: Int) : KernelCheckMethodSummaryCopy
    data class IdentityDiverged(val fields: List<KernelIdentityField>) : KernelCheckMethodSummaryCopy
    data class Hits(val count: Int) : KernelCheckMethodSummaryCopy
    data class CveState(val state: KernelCheckCvePatchState) : KernelCheckMethodSummaryCopy
}

sealed interface KernelCheckMethodDetailCopy {
    data object NoIdentityPair : KernelCheckMethodDetailCopy
    data object Arm64UnsupportedAbi : KernelCheckMethodDetailCopy
    data object Arm64AffinityUnavailable : KernelCheckMethodDetailCopy
    data class Arm64CpuidUnavailable(
        val rawTail: String? = null,
        val observations: List<KernelCheckCpuObservationDetail> = emptyList(),
    ) : KernelCheckMethodDetailCopy
    data object Arm64NoComparableCpu : KernelCheckMethodDetailCopy
    data class Arm64CpuObservations(
        val observations: List<KernelCheckCpuObservationDetail>,
    ) : KernelCheckMethodDetailCopy
    data class FindingTemplate(val finding: KernelCheckFinding) : KernelCheckMethodDetailCopy
    data class CveDetail(val detail: KernelCheckCveDetail) : KernelCheckMethodDetailCopy
}
