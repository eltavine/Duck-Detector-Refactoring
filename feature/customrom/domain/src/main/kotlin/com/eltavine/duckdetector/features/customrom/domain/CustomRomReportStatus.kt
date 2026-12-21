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

package com.eltavine.duckdetector.features.customrom.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind

fun CustomRomReport.toDetectorStatus(): DetectorStatus {
    return when (stage) {
        CustomRomStage.LOADING -> DetectorStatus.info(InfoKind.SUPPORT)
        CustomRomStage.FAILED -> DetectorStatus.info(InfoKind.ERROR)
        CustomRomStage.READY -> when {
            hasIndicators -> DetectorStatus.warning()
            // NativeTest records overlapping allocations separately as error 810.
            // This is an evaluated format error, not a property-modification signal.
            propertyAreaOverlapContexts.isNotEmpty() -> DetectorStatus.info(InfoKind.ERROR)
            hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
    }
}

/** Primitive verdict code (`1..5`) computed directly from domain fields without `DetectorStatus`. */
fun CustomRomReport.toPackedDomainVerdict(): Int = when (stage) {
    CustomRomStage.LOADING -> 1
    CustomRomStage.FAILED -> 2
    CustomRomStage.READY -> when {
        hasIndicators -> 4
        propertyAreaOverlapContexts.isNotEmpty() -> 2
        hasReducedCoverage() -> 1
        else -> 3
    }
}

fun CustomRomReport.hasReducedCoverage(): Boolean {
    return !nativeAvailable ||
            !propertyAreaAvailable ||
            propertyAreaParseFailures > 0 ||
            !symbolScanAvailable ||
            !serviceScanAvailable ||
            packageVisibility != CustomRomPackageVisibility.FULL
}
