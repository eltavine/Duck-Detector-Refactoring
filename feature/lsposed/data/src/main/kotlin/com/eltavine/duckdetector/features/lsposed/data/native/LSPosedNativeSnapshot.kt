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

package com.eltavine.duckdetector.features.lsposed.data.native

import com.eltavine.duckdetector.core.native.NativeCollectionStatus

/** Bytes observed in one sampled Dalvik region; does not establish object ownership. */
data class LSPosedNativeHeapEvidence(
    val keyword: String,
    val identifier: String?,
    val region: String,
    val phase: String,
    val sample: String,
    val regionOffset: Long,
    val startupArgumentLike: Boolean,
    val surroundingToken: String? = null,
)

data class LSPosedNativeHeapSample(
    val phase: String = "",
    val captured: Boolean = false,
    val available: Boolean = false,
    val hitCount: Int = 0,
    val scannedRegions: Int = 0,
    val matches: List<LSPosedNativeHeapEvidence> = emptyList(),
    val mappedBytes: Long = 0,
    val residentBytes: Long = 0,
    val readBytes: Long = 0,
    val budgetExhausted: Boolean = false,
    val coverageComplete: Boolean = false,
    val coverageKnown: Boolean = false,
)

data class LSPosedNativeTrace(
    val group: String,
    val severity: String,
    val label: String,
    val detail: String,
    val heapEvidence: LSPosedNativeHeapEvidence? = null,
)

data class LSPosedNativeSnapshot(
    val available: Boolean = false,
    val mapsAvailable: Boolean = false,
    val heapAvailable: Boolean = false,
    val mapsHitCount: Int = 0,
    val mapsScannedLines: Int = 0,
    val heapHitCount: Int = 0,
    val heapScannedRegions: Int = 0,
    val artClassLoaderAvailable: Boolean = false,
    val artClassLoaderCount: Int = 0,
    val artClassLoaderHitCount: Int = 0,
    val heapMappedBytes: Long = 0,
    val heapResidentBytes: Long = 0,
    val heapReadBytes: Long = 0,
    val heapBudgetExhausted: Boolean = false,
    val heapCoverageComplete: Boolean = false,
    val heapCoverageKnown: Boolean = false,
    val heapPhase: String = "runtime-scan",
    /** Set when independent Heap and Maps calls are merged. Null is the legacy combined payload. */
    val runtimeHeapCaptured: Boolean? = null,
    val earlyHeap: LSPosedNativeHeapSample = LSPosedNativeHeapSample(phase = "early-native-activity"),
    val traces: List<LSPosedNativeTrace> = emptyList(),
    /**
     * Why this snapshot is or is not usable. [available] alone cannot distinguish "the probe ran and
     * found nothing" from "the probe never ran", so the reason is carried here.
     */
    val collection: NativeCollectionStatus = NativeCollectionStatus.Collected,
) {
    val runtimeHeap: LSPosedNativeHeapSample
        get() = LSPosedNativeHeapSample(
            phase = heapPhase,
            captured = runtimeHeapCaptured ?: available,
            available = heapAvailable,
            hitCount = heapHitCount,
            scannedRegions = heapScannedRegions,
            matches = traces.mapNotNull { it.heapEvidence },
            mappedBytes = heapMappedBytes,
            residentBytes = heapResidentBytes,
            readBytes = heapReadBytes,
            budgetExhausted = heapBudgetExhausted,
            coverageComplete = heapCoverageComplete,
            coverageKnown = heapCoverageKnown,
        )
}
