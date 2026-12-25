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
import com.eltavine.duckdetector.core.evidence.DomainVerdict

fun MountReport.toPackedDomainVerdict(): Int = when (stage) {
    MountStage.LOADING -> DomainVerdict.SUPPORT
    MountStage.FAILED -> when {
        dangerSignalCount > 0 -> DomainVerdict.DANGER
        warningSignalCount > 0 -> DomainVerdict.WARNING
        else -> DomainVerdict.ERROR
    }
    MountStage.READY -> when {
        dangerSignalCount > 0 -> DomainVerdict.DANGER
        warningSignalCount > 0 -> DomainVerdict.WARNING
        anonymousDeviceState?.coverageLimited == true -> DomainVerdict.SUPPORT
        findings.any { it.label == "Mount consistency" && it.value in setOf("Unavailable", "Partial coverage") } -> DomainVerdict.SUPPORT
        findings.any {
            (it.id == "early_preload_mnt_strings_status" &&
                (it.value.startsWith("unavailable_") || it.value == "empty_or_invalid")) ||
                (it.label == "NativeTest mount ID coverage" && it.value == "Unavailable")
        } -> DomainVerdict.SUPPORT
        !mountsReadable || !mountInfoReadable -> DomainVerdict.SUPPORT
        else -> DomainVerdict.ALL_CLEAR
    }
}

fun MountReport.toDetectorStatus(): DetectorStatus = DomainVerdict.toStatus(toPackedDomainVerdict())
