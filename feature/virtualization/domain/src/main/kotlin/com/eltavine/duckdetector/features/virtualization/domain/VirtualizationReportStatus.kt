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

package com.eltavine.duckdetector.features.virtualization.domain

import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.DomainVerdict

fun VirtualizationReport.toPackedDomainVerdict(): Int = when (stage) {
    VirtualizationStage.LOADING -> DomainVerdict.SUPPORT
    VirtualizationStage.FAILED -> DomainVerdict.ERROR
    VirtualizationStage.READY -> when {
        dangerSignals.isNotEmpty() -> DomainVerdict.DANGER
        warningSignals.isNotEmpty() -> DomainVerdict.WARNING
        onlyHostAppCorroboration -> DomainVerdict.SUPPORT
        hasReducedCoverage() -> DomainVerdict.SUPPORT
        else -> DomainVerdict.ALL_CLEAR
    }
}

fun VirtualizationReport.toDetectorStatus(): DetectorStatus = DomainVerdict.toStatus(toPackedDomainVerdict())

fun VirtualizationReport.hasReducedCoverage(): Boolean {
    return namespaceCoverageLimited || !nativeAvailable ||
            !startupPreloadAvailable ||
            !startupPreloadContextValid ||
            !crossProcessAvailable ||
            !isolatedProcessAvailable ||
            !eglAvailable ||
            !mountNamespaceAvailable ||
            !syscallPackSupported ||
            packageVisibility != InstalledPackageVisibility.FULL
}
