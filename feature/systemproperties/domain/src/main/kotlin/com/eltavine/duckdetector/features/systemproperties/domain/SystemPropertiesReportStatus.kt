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

package com.eltavine.duckdetector.features.systemproperties.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind

fun SystemPropertiesReport.toDetectorStatus(): DetectorStatus {
    return when (stage) {
        SystemPropertiesStage.LOADING -> DetectorStatus.info(InfoKind.SUPPORT)
        SystemPropertiesStage.FAILED -> DetectorStatus.info(InfoKind.ERROR)
        SystemPropertiesStage.READY -> when {
            hasDangerSignals -> DetectorStatus.danger()
            hasWarningSignals -> DetectorStatus.warning()
            propAreaOverlapContexts.isNotEmpty() -> DetectorStatus.info(InfoKind.ERROR)
            hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
    }
}

/** Primitive verdict code (`1..5`) computed directly from domain fields without `DetectorStatus`. */
fun SystemPropertiesReport.toPackedDomainVerdict(): Int = when (stage) {
    SystemPropertiesStage.LOADING -> 1
    SystemPropertiesStage.FAILED -> 2
    SystemPropertiesStage.READY -> when {
        hasDangerSignals -> 5
        hasWarningSignals -> 4
        propAreaOverlapContexts.isNotEmpty() -> 2
        hasReducedCoverage() -> 1
        else -> 3
    }
}

fun SystemPropertiesReport.hasReducedCoverage(): Boolean {
    return propAreaOverlapContexts.isNotEmpty() || !propAreaAvailable ||
        propAreaParseFailures > 0 || mappedPropertyValuesAvailable == false ||
        buildPropertyConsistencyAvailable == false
}
