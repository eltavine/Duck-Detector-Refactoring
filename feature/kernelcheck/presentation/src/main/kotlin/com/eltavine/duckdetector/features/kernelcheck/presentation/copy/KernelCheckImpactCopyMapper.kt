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
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCvePatchState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckReport
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckStage
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckImpactItemCopy

/** Maps impact & guidance items for every reachable report branch. */
internal fun buildImpactItems(report: KernelCheckReport): List<KernelCheckImpactItemCopy> {
    return when (report.stage) {
        KernelCheckStage.LOADING -> listOf(
            impact(
                KernelCheckCopyKey.IMPACT_GATHERING,
                DetectorStatus.info(InfoKind.SUPPORT),
            ),
        )

        KernelCheckStage.FAILED -> listOf(
            KernelCheckImpactItemCopy(
                text = report.errorMessage?.let(UiText::Literal)
                    ?: kcMessage(KernelCheckCopyKey.IMPACT_FAILED),
                status = DetectorStatus.info(InfoKind.ERROR),
            ),
        )

        KernelCheckStage.READY -> when {
            report.hasHardIndicators -> listOfNotNull(
                impact(
                    KernelCheckCopyKey.IMPACT_IDENTITY_REWRITTEN,
                    DetectorStatus.danger(),
                ).takeIf { report.hasIdentityMismatch },
                impact(
                    KernelCheckCopyKey.IMPACT_CPU_MISMATCH,
                    DetectorStatus.danger(),
                ).takeIf { report.hasCpuIdentityMismatch },
                impact(
                    KernelCheckCopyKey.IMPACT_MODIFIED_KERNELS,
                    DetectorStatus.danger(),
                ),
                impact(
                    KernelCheckCopyKey.IMPACT_HEURISTICS_NOT_COMPROMISE,
                    DetectorStatus.warning(),
                ),
                impact(
                    KernelCheckCopyKey.IMPACT_PLAY_INTEGRITY,
                    DetectorStatus.warning(),
                ),
            )

            report.hasReviewInfoIndicators -> listOf(
                impact(
                    KernelCheckCopyKey.IMPACT_BEHAVIOR_SIGNAL_WEIGHT,
                    DetectorStatus.warning(),
                ),
                impact(
                    KernelCheckCopyKey.IMPACT_CVE_OR_POINTER,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )

            report.hasInformationalCveState -> listOf(
                impact(
                    KernelCheckCopyKey.IMPACT_CVE_FIX_MISSING,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
                impact(
                    KernelCheckCopyKey.IMPACT_SIGNAL_NOT_CARD_WARNING,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )

            report.cvePatchState == KernelCheckCvePatchState.INCONCLUSIVE -> listOf(
                impact(
                    KernelCheckCopyKey.IMPACT_CVE_INCONCLUSIVE,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
                impact(
                    KernelCheckCopyKey.IMPACT_CVE_INCONCLUSIVE_EXPLANATION,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )

            !report.nativeAvailable -> listOf(
                impact(
                    KernelCheckCopyKey.IMPACT_FALLBACK_NO_NATIVE,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
                impact(
                    KernelCheckCopyKey.IMPACT_SUPPORT_ONLY_REDUCED,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )

            else -> listOf(
                impact(
                    KernelCheckCopyKey.IMPACT_NO_SUSPICIOUS_SIGNALS,
                    DetectorStatus.allClear(),
                ),
                impact(
                    KernelCheckCopyKey.IMPACT_HEURISTIC_NOT_STOCK_PROOF,
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )
        }
    }
}

private fun impact(key: KernelCheckCopyKey, status: DetectorStatus): KernelCheckImpactItemCopy =
    KernelCheckImpactItemCopy(text = kcMessage(key), status = status)
