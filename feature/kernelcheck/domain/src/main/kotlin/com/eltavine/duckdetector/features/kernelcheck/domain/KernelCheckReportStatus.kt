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

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind

fun KernelCheckReport.toDetectorStatus(): DetectorStatus {
    return when (stage) {
        KernelCheckStage.LOADING -> DetectorStatus.info(InfoKind.SUPPORT)
        KernelCheckStage.FAILED -> DetectorStatus.info(InfoKind.ERROR)
        KernelCheckStage.READY -> when {
            hasHardIndicators -> DetectorStatus.danger()
            hasReviewInfoIndicators -> DetectorStatus.warning()
            hasInformationalCveState -> DetectorStatus.info(InfoKind.SUPPORT)
            cvePatchState == KernelCheckCvePatchState.INCONCLUSIVE -> DetectorStatus.info(
                InfoKind.SUPPORT
            )

            !nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
    }
}

/** Primitive verdict code (`1..5`) computed directly from domain fields without `DetectorStatus`. */
fun KernelCheckReport.toPackedDomainVerdict(): Int = when (stage) {
    KernelCheckStage.LOADING -> 1
    KernelCheckStage.FAILED -> 2
    KernelCheckStage.READY -> when {
        hasHardIndicators -> 5
        hasReviewInfoIndicators -> 4
        hasInformationalCveState -> 1
        cvePatchState == KernelCheckCvePatchState.INCONCLUSIVE -> 1
        !nativeAvailable -> 1
        else -> 3
    }
}
