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
import com.eltavine.duckdetector.core.evidence.DomainVerdict

fun ZygiskReport.toPackedDomainVerdict(): Int = when (stage) {
    ZygiskStage.LOADING -> DomainVerdict.SUPPORT
    ZygiskStage.FAILED -> DomainVerdict.ERROR
    ZygiskStage.READY -> when {
        strongHitCount > 0 -> DomainVerdict.DANGER
        effectiveHeuristicHitCount >= 2 -> DomainVerdict.DANGER
        effectiveHeuristicHitCount == 1 -> DomainVerdict.WARNING
        fullyClean -> DomainVerdict.ALL_CLEAR
        else -> DomainVerdict.SUPPORT
    }
}

fun ZygiskReport.toDetectorStatus(): DetectorStatus = DomainVerdict.toStatus(toPackedDomainVerdict())
