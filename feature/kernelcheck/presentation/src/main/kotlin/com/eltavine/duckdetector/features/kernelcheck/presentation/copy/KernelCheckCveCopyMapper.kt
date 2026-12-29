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
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCveDetail
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCvePatchState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckProbeDetail

/** Localizes the CVE-2024-43093 probe sentences from their typed semantics. */
internal fun cveDetailText(detail: KernelCheckCveDetail): UiText = when (detail) {
    is KernelCheckCveDetail.Unpatched -> kcMessage(
        KernelCheckCopyKey.DETAIL_CVE_UNPATCHED,
        kcRaw(detail.characterName),
        kcRaw(detail.codePoint),
    )

    is KernelCheckCveDetail.PartiallyPatched -> kcMessage(
        KernelCheckCopyKey.DETAIL_CVE_PARTIAL,
        kcRaw(detail.characterName),
        kcRaw(detail.codePoint),
    )

    is KernelCheckCveDetail.Patched -> kcPlural(
        KernelCheckCopyKey.DETAIL_CVE_PATCHED,
        detail.blockedCount,
        kcCount(detail.blockedCount),
    )

    KernelCheckCveDetail.InconclusiveMixed ->
        kcMessage(KernelCheckCopyKey.DETAIL_CVE_INCONCLUSIVE_MIXED)

    is KernelCheckCveDetail.ZwcInconclusive -> detail.probeDetail?.let(::probeDetailText)
        ?: kcMessage(KernelCheckCopyKey.DETAIL_CVE_ZWC_STABLE)

    is KernelCheckCveDetail.OtherProbeInconclusive -> detail.probeDetail?.let(::probeDetailText)
        ?: kcMessage(KernelCheckCopyKey.DETAIL_CVE_OTHER_STABLE)

    KernelCheckCveDetail.InsufficientEvidence ->
        kcMessage(KernelCheckCopyKey.DETAIL_CVE_INSUFFICIENT)
}

internal fun probeDetailText(detail: KernelCheckProbeDetail): UiText = when (detail) {
    KernelCheckProbeDetail.BasePathListable -> kcMessage(KernelCheckCopyKey.PROBE_BASE_LISTABLE)
    is KernelCheckProbeDetail.Bypassed -> kcMessage(
        KernelCheckCopyKey.PROBE_BYPASSED,
        kcRaw(detail.characterName),
    )

    is KernelCheckProbeDetail.Blocked -> kcMessage(
        KernelCheckCopyKey.PROBE_BLOCKED,
        kcRaw(detail.characterName),
    )

    is KernelCheckProbeDetail.CouldNotExecute -> kcMessage(
        KernelCheckCopyKey.PROBE_NOT_EXECUTED,
        kcRaw(detail.characterName),
    )
}

/** Fixed fallback text used only when no probe detail was recorded. */
internal fun cveDefaultDetailText(state: KernelCheckCvePatchState): UiText = kcMessage(
    when (state) {
        KernelCheckCvePatchState.UNPATCHED -> KernelCheckCopyKey.DETAIL_CVE_DEFAULT_UNPATCHED
        KernelCheckCvePatchState.PARTIALLY_PATCHED -> KernelCheckCopyKey.DETAIL_CVE_DEFAULT_PARTIAL
        KernelCheckCvePatchState.PATCHED -> KernelCheckCopyKey.DETAIL_CVE_DEFAULT_PATCHED
        KernelCheckCvePatchState.INCONCLUSIVE -> KernelCheckCopyKey.DETAIL_CVE_DEFAULT_INCONCLUSIVE
    },
)
