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

package com.eltavine.duckdetector.features.tee.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.DomainVerdict

fun TeeReport.toPackedDomainVerdict(): Int = when (verdict) {
    TeeVerdict.LOADING -> DomainVerdict.SUPPORT
    TeeVerdict.CONSISTENT,
    TeeVerdict.SUSPICIOUS -> when {
        // Consume reducer structure, not prose or row titles.
        // 这里消费 reducer 的结构化级别，不解析文案或行标题。
        supplementaryReviewLevel == TeeSignalLevel.FAIL -> DomainVerdict.DANGER
        supplementaryReviewLevel == TeeSignalLevel.WARN -> DomainVerdict.WARNING
        verdict == TeeVerdict.SUSPICIOUS -> DomainVerdict.WARNING
        supplementaryIndicatorCount > 0 -> DomainVerdict.WARNING
        !nativeProbesAvailable || keystoreCoverageLimited -> DomainVerdict.SUPPORT
        else -> DomainVerdict.ALL_CLEAR
    }
    TeeVerdict.TAMPERED, TeeVerdict.BROKEN -> DomainVerdict.DANGER
    TeeVerdict.INCONCLUSIVE -> if (supplementaryReviewLevel == TeeSignalLevel.FAIL) DomainVerdict.DANGER else DomainVerdict.ERROR
}

fun TeeReport.toDetectorStatus(): DetectorStatus = DomainVerdict.toStatus(toPackedDomainVerdict())
