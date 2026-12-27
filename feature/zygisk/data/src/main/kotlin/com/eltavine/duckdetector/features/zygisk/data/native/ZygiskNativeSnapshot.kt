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

package com.eltavine.duckdetector.features.zygisk.data.native

import com.eltavine.duckdetector.core.native.NativeCollectionStatus
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskNativeTraceKind

data class ZygiskNativeTrace(
    val group: String,
    val severity: String,
    val label: String,
    val detail: String,
    val kind: ZygiskNativeTraceKind = ZygiskNativeTraceKind.UNKNOWN,
)

enum class ZygiskSolistAccountingState {
    NOT_EVALUATED,
    EVALUATED,
    PARTIAL,
    UNAVAILABLE,
}

data class ZygiskSolistAccountingObservation(
    val state: ZygiskSolistAccountingState = ZygiskSolistAccountingState.NOT_EVALUATED,
    val countersEvaluated: Boolean = false,
    val allocatorEvaluated: Boolean = false,
    val dlpiAdds: Long = 0L,
    val dlpiSubs: Long = 0L,
    val observedEntries: Int = 0,
    val matchedBlocks: Int = 0,
    val unfilledHoles: Long = 0L,
    val reclaimedBlocks: Long = 0L,
    val reason: String = "",
)

data class ZygiskNativeSnapshot(
    val available: Boolean = false,
    val heapAvailable: Boolean = false,
    val tracerPid: Int = -1,
    val strongHitCount: Int = 0,
    val heuristicHitCount: Int = 0,
    val solistHitCount: Int = 0,
    val vmapHitCount: Int = 0,
    val atexitHitCount: Int = 0,
    val pthreadKeyHitCount: Int = 0,
    val smapsHitCount: Int = 0,
    val namespaceHitCount: Int = 0,
    val linkerHookHitCount: Int = 0,
    val heapHitCount: Int = 0,
    val threadHitCount: Int = 0,
    val fdHitCount: Int = 0,
    val traces: List<ZygiskNativeTrace> = emptyList(),
    /**
     * Why this snapshot is or is not usable. [available] alone cannot distinguish "the probe ran and
     * found nothing" from "the probe never ran", so the reason is carried here.
     */
    val collection: NativeCollectionStatus = NativeCollectionStatus.Collected,
    val simdStack: ZygiskSimdStackObservation = ZygiskSimdStackObservation(),
    val atexitTable: ZygiskAtexitObservation = ZygiskAtexitObservation(),
    val pthreadKeyTable: ZygiskPthreadKeyObservation = ZygiskPthreadKeyObservation(),
    val solistAccounting: ZygiskSolistAccountingObservation = ZygiskSolistAccountingObservation(),
    val zygiskBridge: Boolean? = null,
)
