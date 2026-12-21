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

package com.eltavine.duckdetector.features.playintegrityfix.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind

fun PlayIntegrityFixReport.toDetectorStatus(): DetectorStatus {
    return when (stage) {
        PlayIntegrityFixStage.LOADING -> DetectorStatus.info(InfoKind.SUPPORT)
        PlayIntegrityFixStage.FAILED -> DetectorStatus.info(InfoKind.ERROR)
        PlayIntegrityFixStage.READY -> when {
            dangerSignalCount > 0 -> DetectorStatus.danger()
            warningSignalCount > 0 -> DetectorStatus.warning()
            !nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
    }
}

/** Primitive verdict code (`1..5`) computed directly from domain fields without `DetectorStatus`. */
fun PlayIntegrityFixReport.toPackedDomainVerdict(): Int = when (stage) {
    PlayIntegrityFixStage.LOADING -> 1
    PlayIntegrityFixStage.FAILED -> 2
    PlayIntegrityFixStage.READY -> when {
        dangerSignalCount > 0 -> 5
        warningSignalCount > 0 -> 4
        !nativeAvailable -> 1
        else -> 3
    }
}
