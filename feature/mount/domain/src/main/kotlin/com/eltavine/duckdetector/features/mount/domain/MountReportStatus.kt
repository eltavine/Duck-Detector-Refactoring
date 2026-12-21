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

package com.eltavine.duckdetector.features.mount.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind

fun MountReport.toDetectorStatus(): DetectorStatus {
    return when (stage) {
        MountStage.LOADING -> DetectorStatus.info(InfoKind.SUPPORT)
        MountStage.FAILED -> when {
            dangerSignalCount > 0 -> DetectorStatus.danger()
            warningSignalCount > 0 -> DetectorStatus.warning()
            else -> DetectorStatus.info(InfoKind.ERROR)
        }
        MountStage.READY -> when {
            dangerSignalCount > 0 -> DetectorStatus.danger()
            warningSignalCount > 0 -> DetectorStatus.warning()
            anonymousDeviceState?.coverageLimited == true -> DetectorStatus.info(InfoKind.SUPPORT)
            findings.any { it.label == "Mount consistency" && it.value in setOf("Unavailable", "Partial coverage") } -> DetectorStatus.info(InfoKind.SUPPORT)
            findings.any {
                (it.id == "early_preload_mnt_strings_status" &&
                    (it.value.startsWith("unavailable_") || it.value == "empty_or_invalid")) ||
                    (it.label == "NativeTest mount ID coverage" && it.value == "Unavailable")
            } -> DetectorStatus.info(InfoKind.SUPPORT)
            !mountsReadable || !mountInfoReadable -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
    }
}

/** Primitive verdict code (`1..5`) computed directly from domain fields without `DetectorStatus`. */
fun MountReport.toPackedDomainVerdict(): Int = when (stage) {
    MountStage.LOADING -> 1
    MountStage.FAILED -> when {
        dangerSignalCount > 0 -> 5
        warningSignalCount > 0 -> 4
        else -> 2
    }
    MountStage.READY -> when {
        dangerSignalCount > 0 -> 5
        warningSignalCount > 0 -> 4
        anonymousDeviceState?.coverageLimited == true -> 1
        findings.any { it.label == "Mount consistency" && it.value in setOf("Unavailable", "Partial coverage") } -> 1
        findings.any {
            (it.id == "early_preload_mnt_strings_status" &&
                (it.value.startsWith("unavailable_") || it.value == "empty_or_invalid")) ||
                (it.label == "NativeTest mount ID coverage" && it.value == "Unavailable")
        } -> 1
        !mountsReadable || !mountInfoReadable -> 1
        else -> 3
    }
}
