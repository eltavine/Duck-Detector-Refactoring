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

package com.eltavine.duckdetector.features.sui.domain

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind

/**
 * The verdict of a Sui scan.
 *
 * A scan whose probes could not observe the device is informational, never clean: an empty list of
 * signals is evidence of absence only when a probe actually looked.
 */
fun SuiReport.toDetectorStatus(): DetectorStatus = when (stage) {
    SuiStage.LOADING -> DetectorStatus.info(InfoKind.SUPPORT)
    SuiStage.FAILED -> DetectorStatus.info(InfoKind.ERROR)
    SuiStage.READY -> when {
        signals.any { it.state == SuiSignalState.DETECTED || it.state == SuiSignalState.TIMING_ANOMALY } -> DetectorStatus.danger()
        signals.any { it.state == SuiSignalState.ARTIFACT || it.state == SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY } -> DetectorStatus.warning()
        signals.any { it.state == SuiSignalState.UNAVAILABLE } -> DetectorStatus.info(InfoKind.SUPPORT)
        !probed -> DetectorStatus.info(InfoKind.SUPPORT)
        else -> DetectorStatus.allClear()
    }
}

/** Primitive verdict code (`1..5`) computed directly from domain fields without `DetectorStatus`. */
fun SuiReport.toPackedDomainVerdict(): Int = when (stage) {
    SuiStage.LOADING -> 1
    SuiStage.FAILED -> 2
    SuiStage.READY -> when {
        signals.any { it.state == SuiSignalState.DETECTED || it.state == SuiSignalState.TIMING_ANOMALY } -> 5
        signals.any { it.state == SuiSignalState.ARTIFACT || it.state == SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY } -> 4
        signals.any { it.state == SuiSignalState.UNAVAILABLE } -> 1
        !probed -> 1
        else -> 3
    }
}
