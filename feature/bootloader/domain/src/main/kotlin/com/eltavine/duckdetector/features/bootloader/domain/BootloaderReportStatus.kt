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

package com.eltavine.duckdetector.features.bootloader.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind

fun BootloaderReport.toDetectorStatus(): DetectorStatus {
    return when (stage) {
        BootloaderStage.LOADING -> DetectorStatus.info(InfoKind.SUPPORT)
        BootloaderStage.FAILED -> DetectorStatus.info(InfoKind.ERROR)
        BootloaderStage.READY -> when {
            dangerFindings.isNotEmpty() -> DetectorStatus.danger()
            warningFindings.isNotEmpty() -> DetectorStatus.warning()
            evidenceMode == BootloaderEvidenceMode.UNAVAILABLE -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
    }
}

/** Primitive verdict code (`1..5`) computed directly from domain fields without `DetectorStatus`. */
fun BootloaderReport.toPackedDomainVerdict(): Int = when (stage) {
    BootloaderStage.LOADING -> 1
    BootloaderStage.FAILED -> 2
    BootloaderStage.READY -> when {
        dangerFindings.isNotEmpty() -> 5
        warningFindings.isNotEmpty() -> 4
        evidenceMode == BootloaderEvidenceMode.UNAVAILABLE -> 1
        else -> 3
    }
}
