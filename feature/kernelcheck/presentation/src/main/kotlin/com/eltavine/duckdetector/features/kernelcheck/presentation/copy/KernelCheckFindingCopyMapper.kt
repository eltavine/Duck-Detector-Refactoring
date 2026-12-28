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

package com.eltavine.duckdetector.features.kernelcheck.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCpuObservationDetail
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCpuObservationState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckDivergenceExplanation
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFinding
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingKind
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckIdentityDivergence
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelIdentityField

/**
 * Localizes fixed finding labels, count-driven values and fixed detail templates. Values and
 * details backed by raw evidence, and findings without typed semantics, remain literal.
 */
internal fun findingLabelCopy(finding: KernelCheckFinding): UiText {
    if (finding.kind == KernelCheckFindingKind.CVE_PATCH_STATE) {
        return UiText.Literal(finding.label)
    }
    val key = when (finding.kind) {
        KernelCheckFindingKind.EMOJI -> KernelCheckCopyKey.LABEL_EMOJI_MARKERS
        KernelCheckFindingKind.CHINESE_CHARS -> KernelCheckCopyKey.LABEL_CHINESE_GLYPHS
        KernelCheckFindingKind.NON_LATIN_SCRIPTS ->
            KernelCheckCopyKey.LABEL_OTHER_LANGUAGE_SCRIPTS

        KernelCheckFindingKind.TELEGRAM_REF -> KernelCheckCopyKey.LABEL_TELEGRAM_REFERENCE
        KernelCheckFindingKind.AT_MENTION -> KernelCheckCopyKey.LABEL_MENTIONS
        KernelCheckFindingKind.CUSTOM_KERNEL -> KernelCheckCopyKey.LABEL_CUSTOM_IDENTIFIERS
        KernelCheckFindingKind.NON_RELEASE_KERNEL_VERSION ->
            KernelCheckCopyKey.LABEL_KERNEL_MAJOR_VERSION

        KernelCheckFindingKind.SUSPICIOUS_CMDLINE -> KernelCheckCopyKey.LABEL_BOOT_CMDLINE
        KernelCheckFindingKind.KPTR_EXPOSED -> KernelCheckCopyKey.LABEL_KERNEL_POINTERS
        KernelCheckFindingKind.KERNEL_IDENTITY_MISMATCH ->
            KernelCheckCopyKey.LABEL_KERNEL_IDENTITY_SOURCES

        KernelCheckFindingKind.ARM64_CPU_IDENTITY_MISMATCH ->
            KernelCheckCopyKey.LABEL_ARM64_CPU_IDENTITY

        KernelCheckFindingKind.CVE_PATCH_STATE -> error("handled as literal above")
    }
    return kcMessage(key)
}

internal fun findingValueCopy(finding: KernelCheckFinding): UiText {
    val semantics = finding.semantics
    return when (finding.kind) {
        KernelCheckFindingKind.SUSPICIOUS_CMDLINE -> {
            val count = semantics?.count
            if (count != null) {
                kcPlural(KernelCheckCopyKey.CMDLINE_HITS_VALUE, count, kcCount(count))
            } else {
                UiText.Literal(finding.value)
            }
        }

        KernelCheckFindingKind.ARM64_CPU_IDENTITY_MISMATCH -> {
            val count = semantics?.count
            if (count != null) {
                kcPlural(KernelCheckCopyKey.ARM64_MISMATCH_VALUE, count, kcCount(count))
            } else {
                UiText.Literal(finding.value)
            }
        }

        KernelCheckFindingKind.KPTR_EXPOSED -> kcMessage(KernelCheckCopyKey.STATE_EXPOSED)
        KernelCheckFindingKind.KERNEL_IDENTITY_MISMATCH -> {
            val divergences = semantics?.identityDivergences.orEmpty()
            if (divergences.isNotEmpty()) {
                identityDivergedValueCopy(divergences.map { it.field }, finding.value)
            } else {
                UiText.Literal(finding.value)
            }
        }

        KernelCheckFindingKind.CVE_PATCH_STATE -> {
            val state = semantics?.cvePatchState
            if (state != null) cveStateText(state) else UiText.Literal(finding.value)
        }

        else -> UiText.Literal(finding.value)
    }
}

internal fun findingDetailLines(finding: KernelCheckFinding): List<UiText> {
    val detail = finding.detail ?: return emptyList()
    val semantics = finding.semantics
    return when (finding.kind) {
        KernelCheckFindingKind.EMOJI ->
            if (semantics != null) {
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_EMOJI))
            } else {
                listOf(UiText.Literal(detail))
            }

        KernelCheckFindingKind.CHINESE_CHARS ->
            if (semantics != null) {
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_CHINESE))
            } else {
                listOf(UiText.Literal(detail))
            }

        KernelCheckFindingKind.NON_LATIN_SCRIPTS -> {
            val scriptNames = semantics?.args?.getOrNull(0)
            val samples = semantics?.args?.getOrNull(1)
            when {
                scriptNames == null || samples == null -> listOf(UiText.Literal(detail))
                scriptNames.isBlank() -> listOf(
                    kcMessage(
                        KernelCheckCopyKey.DETAIL_NON_LATIN_NO_SCRIPTS,
                        kcRaw(samples),
                    ),
                )

                else -> listOf(
                    kcMessage(
                        KernelCheckCopyKey.DETAIL_NON_LATIN_WITH_SCRIPTS,
                        kcRaw(scriptNames),
                        kcRaw(samples),
                    ),
                )
            }
        }

        KernelCheckFindingKind.TELEGRAM_REF ->
            if (semantics != null) {
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_TELEGRAM))
            } else {
                listOf(UiText.Literal(detail))
            }

        KernelCheckFindingKind.AT_MENTION ->
            if (semantics != null) {
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_AT_MENTION))
            } else {
                listOf(UiText.Literal(detail))
            }

        KernelCheckFindingKind.CUSTOM_KERNEL ->
            if (semantics != null) {
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_CUSTOM_KERNEL))
            } else {
                listOf(UiText.Literal(detail))
            }

        KernelCheckFindingKind.NON_RELEASE_KERNEL_VERSION -> {
            val majorVersion = semantics?.args?.firstOrNull()
            if (majorVersion != null) {
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_NON_RELEASE_VERSION, kcRaw(majorVersion)))
            } else {
                listOf(UiText.Literal(detail))
            }
        }

        KernelCheckFindingKind.KPTR_EXPOSED -> {
            if (semantics != null && !semantics.rawDetail) {
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_KPTR_DISABLED))
            } else {
                listOf(UiText.Literal(detail))
            }
        }

        KernelCheckFindingKind.KERNEL_IDENTITY_MISMATCH -> {
            val divergences = semantics?.identityDivergences.orEmpty()
            if (divergences.isNotEmpty()) {
                listOf(identityDivergenceDetailCopy(divergences, detail))
            } else {
                listOf(UiText.Literal(detail))
            }
        }

        KernelCheckFindingKind.ARM64_CPU_IDENTITY_MISMATCH -> {
            val observations = semantics?.cpuObservations.orEmpty()
            if (observations.isNotEmpty()) {
                observations.map(::cpuObservationCopy)
            } else {
                listOf(UiText.Literal(detail))
            }
        }

        KernelCheckFindingKind.CVE_PATCH_STATE -> {
            val cveDetail = semantics?.cveDetail
            if (cveDetail != null) {
                listOf(cveDetailText(cveDetail))
            } else {
                listOf(UiText.Literal(detail))
            }
        }

        KernelCheckFindingKind.SUSPICIOUS_CMDLINE -> listOf(UiText.Literal(detail))
    }
}

/**
 * Renders one CPU observation entirely from typed values. Register values, source labels and the
 * logical CPU index remain raw technical data; missing MIDR values reuse the localized N/A state.
 */
internal fun cpuObservationCopy(observation: KernelCheckCpuObservationDetail): UiText {
    val cachedMidr = observation.cachedMidr?.let(::kcRaw)
        ?: kcNested(kcMessage(KernelCheckCopyKey.STATE_NA))
    val mrsMidr = observation.mrsMidr?.let(::kcRaw)
        ?: kcNested(kcMessage(KernelCheckCopyKey.STATE_NA))
    val values: Array<TextArg> = arrayOf(
        kcRaw(observation.cpu.toString()),
        cachedMidr,
        kcRaw(observation.cachedSource),
        mrsMidr,
    )
    return when (val state = observation.state) {
        KernelCheckCpuObservationState.AffinityFailed -> kcMessage(
            KernelCheckCopyKey.CPU_OBSERVATION_AFFINITY_FAILED,
            *values,
        )

        KernelCheckCpuObservationState.CachedMidrUnavailable -> kcMessage(
            KernelCheckCopyKey.CPU_OBSERVATION_CACHED_MIDR_UNAVAILABLE,
            *values,
        )

        is KernelCheckCpuObservationState.MrsNotConfirmed -> kcMessage(
            KernelCheckCopyKey.CPU_OBSERVATION_MRS_NOT_CONFIRMED,
            *values,
            kcCount(state.readsOffCpu),
        )

        KernelCheckCpuObservationState.MrsUnstable -> kcMessage(
            KernelCheckCopyKey.CPU_OBSERVATION_MRS_UNSTABLE,
            *values,
        )

        KernelCheckCpuObservationState.MrsUnavailable -> kcMessage(
            KernelCheckCopyKey.CPU_OBSERVATION_MRS_UNAVAILABLE,
            *values,
        )

        KernelCheckCpuObservationState.Consistent -> kcMessage(
            KernelCheckCopyKey.CPU_OBSERVATION_CONSISTENT,
            *values,
        )

        KernelCheckCpuObservationState.Mismatch -> kcMessage(
            KernelCheckCopyKey.CPU_OBSERVATION_MISMATCH,
            *values,
        )
    }
}

internal fun identityDivergedValueCopy(
    fields: List<KernelIdentityField>,
    fallback: String,
): UiText = when (fields.size) {
    1 -> kcMessage(
        KernelCheckCopyKey.IDENTITY_MISMATCH_VALUE_ONE,
        kcNested(fieldLabel(fields[0])),
    )

    2 -> kcMessage(
        KernelCheckCopyKey.IDENTITY_MISMATCH_VALUE_TWO,
        kcNested(fieldLabel(fields[0])),
        kcNested(fieldLabel(fields[1])),
    )

    else -> UiText.Literal(fallback)
}

internal fun identityDivergenceDetailCopy(
    divergences: List<KernelCheckIdentityDivergence>,
    fallback: String,
): UiText = when (divergences.size) {
    1 -> {
        val (field, reads, explanation) = divergenceArgs(divergences[0])
        UiText.Message(
            key = KernelCheckCopyKey.DETAIL_IDENTITY_MISMATCH_ONE,
            args = listOf(field, reads, explanation),
        )
    }

    2 -> {
        val first = divergenceArgs(divergences[0])
        val second = divergenceArgs(divergences[1])
        UiText.Message(
            key = KernelCheckCopyKey.DETAIL_IDENTITY_MISMATCH_TWO,
            args = listOf(first.first, first.second, first.third, second.first, second.second, second.third),
        )
    }

    else -> UiText.Literal(fallback)
}

private fun divergenceArgs(
    divergence: KernelCheckIdentityDivergence,
): Triple<TextArg, TextArg, TextArg> =
    Triple(
        kcNested(fieldLabel(divergence.field)),
        kcRaw(divergence.rawReadLines.joinToString("\n")),
        kcNested(divergenceExplanationText(divergence.explanation)),
    )

internal fun fieldLabel(field: KernelIdentityField): UiText = kcMessage(
    when (field) {
        KernelIdentityField.RELEASE -> KernelCheckCopyKey.LABEL_KERNEL_RELEASE
        KernelIdentityField.BUILD_VERSION -> KernelCheckCopyKey.LABEL_KERNEL_BUILD_VERSION
    },
)

private fun divergenceExplanationText(explanation: KernelCheckDivergenceExplanation): UiText =
    kcMessage(
        when (explanation) {
            KernelCheckDivergenceExplanation.LIVE_SYSCALL_READS_DISAGREE ->
                KernelCheckCopyKey.DIVERGENCE_LIVE_SYSCALL_READS_DISAGREE

            KernelCheckDivergenceExplanation.PROCFS_READS_DISAGREE ->
                KernelCheckCopyKey.DIVERGENCE_PROCFS_READS_DISAGREE

            KernelCheckDivergenceExplanation.SYSCALL_VS_PROCFS ->
                KernelCheckCopyKey.DIVERGENCE_SYSCALL_VS_PROCFS

            KernelCheckDivergenceExplanation.ZYGOTE_VS_SYSCALL ->
                KernelCheckCopyKey.DIVERGENCE_ZYGOTE_VS_SYSCALL

            KernelCheckDivergenceExplanation.ZYGOTE_VS_PROCFS ->
                KernelCheckCopyKey.DIVERGENCE_ZYGOTE_VS_PROCFS

            KernelCheckDivergenceExplanation.OTHER_SOURCES_DISAGREE ->
                KernelCheckCopyKey.DIVERGENCE_OTHER_SOURCES_DISAGREE
        },
    )
