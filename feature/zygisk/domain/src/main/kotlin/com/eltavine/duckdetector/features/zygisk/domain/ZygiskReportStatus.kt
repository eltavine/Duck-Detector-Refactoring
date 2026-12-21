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

package com.eltavine.duckdetector.features.zygisk.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind

fun ZygiskReport.toDetectorStatus(): DetectorStatus {
    return when (stage) {
        ZygiskStage.LOADING -> DetectorStatus.info(InfoKind.SUPPORT)
        ZygiskStage.FAILED -> DetectorStatus.info(InfoKind.ERROR)
        ZygiskStage.READY -> when {
            strongHitCount > 0 -> DetectorStatus.danger()
            effectiveHeuristicHitCount >= 2 -> DetectorStatus.danger()
            effectiveHeuristicHitCount == 1 -> DetectorStatus.warning()
            fullyClean -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        }
    }
}

/** Primitive verdict code (`1..5`) computed directly from domain fields without `DetectorStatus`. */
fun ZygiskReport.toPackedDomainVerdict(): Int = when (stage) {
    ZygiskStage.LOADING -> 1
    ZygiskStage.FAILED -> 2
    ZygiskStage.READY -> when {
        strongHitCount > 0 -> 5
        effectiveHeuristicHitCount >= 2 -> 5
        effectiveHeuristicHitCount == 1 -> 4
        fullyClean -> 3
        else -> 1
    }
}
