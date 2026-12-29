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

package com.eltavine.duckdetector.features.kernelcheck.data.rules

import com.eltavine.duckdetector.features.kernelcheck.data.native.Arm64CpuIdentityObservation
import com.eltavine.duckdetector.features.kernelcheck.data.native.Arm64CpuIdentityProbeStatus
import com.eltavine.duckdetector.features.kernelcheck.data.native.CachedCpuIdentitySource
import com.eltavine.duckdetector.features.kernelcheck.data.native.MrsReadState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCpuObservationDetail
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCpuObservationState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFinding
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingSemantics
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingKind
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingSeverity
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethod
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodCopy
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodDetailCopy
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodOutcome
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodResult
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodSummaryCopy

data class Arm64CpuIdentityAssessment(
    val finding: KernelCheckFinding?,
    val method: KernelCheckMethodResult,
)

class Arm64CpuIdentityConsistencyEvaluator {

    fun evaluate(
        status: Arm64CpuIdentityProbeStatus,
        observations: List<Arm64CpuIdentityObservation>,
    ): Arm64CpuIdentityAssessment {
        // A read the probe could not attribute to the pinned CPU belongs to some other core, and
        // on a heterogeneous SoC comparing it would report a mismatch the kernel never made.
        val comparable = observations.filter { observation ->
            observation.affinitySucceeded &&
                    observation.cachedMidr != null &&
                    observation.mrsReadState == MrsReadState.VERIFIED &&
                    observation.mrsMidr != null
        }
        val mismatches = comparable.filter { observation ->
            normalizeMidr(observation.cachedMidr!!, observation.cachedSource) !=
                    normalizeMidr(observation.mrsMidr!!, observation.cachedSource)
        }
        val detail = observations.joinToString(separator = "\n", transform = ::formatObservation)
        val observationDetails = observations.map(::observationDetail)
        val hasCompleteCoverage = status == Arm64CpuIdentityProbeStatus.COMPLETED &&
                observations.isNotEmpty() &&
                comparable.size == observations.size

        val finding = mismatches.takeIf { it.isNotEmpty() }?.let {
            KernelCheckFinding(
                kind = KernelCheckFindingKind.ARM64_CPU_IDENTITY_MISMATCH,
                label = "ARM64 CPU identity",
                value = "${it.size} core mismatch(es)",
                detail = detail,
                severity = KernelCheckFindingSeverity.HARD,
                semantics = KernelCheckFindingSemantics(
                    count = it.size,
                    cpuObservations = observationDetails,
                ),
            )
        }

        val method = when {
            finding != null -> KernelCheckMethodResult(
                method = KernelCheckMethod.ARM64_CPU_IDENTITY,
                summary = finding.value,
                outcome = KernelCheckMethodOutcome.DETECTED,
                detail = detail,
                copy = KernelCheckMethodCopy(
                    summary = KernelCheckMethodSummaryCopy.CpuMismatch(mismatches.size),
                    detail = KernelCheckMethodDetailCopy.Arm64CpuObservations(observationDetails),
                ),
            )

            hasCompleteCoverage -> KernelCheckMethodResult(
                method = KernelCheckMethod.ARM64_CPU_IDENTITY,
                summary = "${comparable.size} CPU(s) agree",
                outcome = KernelCheckMethodOutcome.CLEAN,
                detail = detail,
                copy = KernelCheckMethodCopy(
                    summary = KernelCheckMethodSummaryCopy.CpuAgree(comparable.size),
                    detail = KernelCheckMethodDetailCopy.Arm64CpuObservations(observationDetails),
                ),
            )

            comparable.isNotEmpty() -> supportMethod(
                summary = "Partial (${comparable.size}/${observations.size} CPUs)",
                detail = detail,
                summaryCopy = KernelCheckMethodSummaryCopy.CpuPartial(
                    comparable = comparable.size,
                    total = observations.size,
                ),
                detailCopy = KernelCheckMethodDetailCopy.Arm64CpuObservations(observationDetails),
            )

            status == Arm64CpuIdentityProbeStatus.UNSUPPORTED_ABI -> supportMethod(
                summary = "Unsupported ABI",
                detail = "Pinned MIDR_EL1 comparison is available only on ARM64.",
                summaryCopy = KernelCheckMethodSummaryCopy.UnsupportedAbi,
                detailCopy = KernelCheckMethodDetailCopy.Arm64UnsupportedAbi,
            )

            status == Arm64CpuIdentityProbeStatus.AFFINITY_UNAVAILABLE -> supportMethod(
                summary = "Affinity unavailable",
                detail = "The current thread's CPU affinity could not be read, so a same-CPU comparison was not safe.",
                summaryCopy = KernelCheckMethodSummaryCopy.AffinityUnavailable,
                detailCopy = KernelCheckMethodDetailCopy.Arm64AffinityUnavailable,
            )

            // A kernel without the MRS emulation can never answer this, which is a different state
            // from a read that was attempted and failed.
            status == Arm64CpuIdentityProbeStatus.CPUID_EMULATION_UNAVAILABLE -> supportMethod(
                summary = "CPUID emulation unavailable",
                detail = buildString {
                    append(
                        "The kernel does not advertise HWCAP_CPUID, so EL0 has no MRS emulation " +
                            "for MIDR_EL1 and no register value exists to compare against the " +
                            "cached identity.",
                    )
                    if (detail.isNotBlank()) {
                        append('\n')
                        append(detail)
                    }
                },
                summaryCopy = KernelCheckMethodSummaryCopy.CpuidEmulationUnavailable,
                detailCopy = KernelCheckMethodDetailCopy.Arm64CpuidUnavailable(
                    observations = observationDetails,
                ),
            )

            else -> supportMethod(
                summary = "Unavailable",
                detail = detail.ifBlank {
                    "No logical CPU yielded both a cached MIDR and an emulated MIDR_EL1 read confirmed on that CPU."
                },
                summaryCopy = KernelCheckMethodSummaryCopy.Unavailable,
                detailCopy = if (detail.isBlank()) {
                    KernelCheckMethodDetailCopy.Arm64NoComparableCpu
                } else {
                    KernelCheckMethodDetailCopy.Arm64CpuObservations(observationDetails)
                },
            )
        }

        return Arm64CpuIdentityAssessment(finding = finding, method = method)
    }

    internal fun normalizeMidr(
        midr: Long,
        cachedSource: CachedCpuIdentitySource,
    ): Long {
        return if (cachedSource == CachedCpuIdentitySource.PROC_CPUINFO) {
            midr and PROC_IDENTITY_FIELD_MASK
        } else {
            midr and UINT32_MASK
        }
    }

    private fun formatObservation(observation: Arm64CpuIdentityObservation): String {
        val state = when (val typedState = observationState(observation)) {
            KernelCheckCpuObservationState.AffinityFailed -> "affinity failed"
            KernelCheckCpuObservationState.CachedMidrUnavailable -> "cached MIDR unavailable"
            is KernelCheckCpuObservationState.MrsNotConfirmed ->
                "MRS read not confirmed on this CPU (${typedState.readsOffCpu} ran elsewhere)"

            KernelCheckCpuObservationState.MrsUnstable ->
                "MIDR_EL1 changed between reads on this CPU"

            KernelCheckCpuObservationState.MrsUnavailable -> "MRS MIDR_EL1 unavailable"
            KernelCheckCpuObservationState.Consistent -> "consistent"
            KernelCheckCpuObservationState.Mismatch -> "mismatch"
        }
        return buildString {
            append("CPU ")
            append(observation.cpu)
            append(": cached=")
            append(observation.cachedMidr.formatMidr())
            append(" (")
            append(observation.cachedSource.label)
            append("), mrs=")
            append(observation.mrsMidr.formatMidr())
            append(", ")
            append(state)
        }
    }

    private fun observationState(
        observation: Arm64CpuIdentityObservation,
    ): KernelCheckCpuObservationState {
        val cachedMidr = observation.cachedMidr
        val mrsMidr = observation.mrsMidr
        return when {
            !observation.affinitySucceeded -> KernelCheckCpuObservationState.AffinityFailed
            cachedMidr == null -> KernelCheckCpuObservationState.CachedMidrUnavailable
            observation.mrsReadState == MrsReadState.UNATTRIBUTED ->
                KernelCheckCpuObservationState.MrsNotConfirmed(observation.readsOffCpu)

            observation.mrsReadState == MrsReadState.UNSTABLE ->
                KernelCheckCpuObservationState.MrsUnstable

            observation.mrsReadState != MrsReadState.VERIFIED || mrsMidr == null ->
                KernelCheckCpuObservationState.MrsUnavailable

            normalizeMidr(cachedMidr, observation.cachedSource) ==
                    normalizeMidr(mrsMidr, observation.cachedSource) ->
                KernelCheckCpuObservationState.Consistent

            else -> KernelCheckCpuObservationState.Mismatch
        }
    }

    private fun observationDetail(
        observation: Arm64CpuIdentityObservation,
    ): KernelCheckCpuObservationDetail = KernelCheckCpuObservationDetail(
        cpu = observation.cpu,
        cachedMidr = observation.cachedMidr.formatObservedMidr(),
        cachedSource = observation.cachedSource.label,
        mrsMidr = observation.mrsMidr.formatObservedMidr(),
        state = observationState(observation),
    )

    private fun supportMethod(
        summary: String,
        detail: String,
        summaryCopy: KernelCheckMethodSummaryCopy? = null,
        detailCopy: KernelCheckMethodDetailCopy? = null,
    ): KernelCheckMethodResult {
        return KernelCheckMethodResult(
            method = KernelCheckMethod.ARM64_CPU_IDENTITY,
            summary = summary,
            outcome = KernelCheckMethodOutcome.SUPPORT,
            detail = detail,
            copy = KernelCheckMethodCopy(summary = summaryCopy, detail = detailCopy),
        )
    }

    private fun Long?.formatObservedMidr(): String? =
        this?.let { "0x${it.toString(radix = 16).padStart(8, '0')}" }

    private fun Long?.formatMidr(): String = formatObservedMidr() ?: "N/A"

    private val CachedCpuIdentitySource.label: String
        get() = when (this) {
            CachedCpuIdentitySource.SYSFS -> "sysfs"
            CachedCpuIdentitySource.PROC_CPUINFO -> "/proc/cpuinfo"
            CachedCpuIdentitySource.NONE -> "none"
        }

    private companion object {
        // Architecture[19:16] is omitted because /proc/cpuinfo reports a fixed architecture value.
        const val PROC_IDENTITY_FIELD_MASK = 0xfff0_ffffL
        const val UINT32_MASK = 0xffff_ffffL
    }
}
