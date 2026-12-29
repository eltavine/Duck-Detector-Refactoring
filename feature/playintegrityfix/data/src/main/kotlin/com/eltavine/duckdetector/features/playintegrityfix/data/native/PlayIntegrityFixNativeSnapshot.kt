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

package com.eltavine.duckdetector.features.playintegrityfix.data.native

import com.eltavine.duckdetector.core.native.NativeCollectionStatus
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixTraceLabel

data class PlayIntegrityFixNativeTrace(
    val severity: String,
    val label: String,
    val detail: String,
    /**
     * Typed identity of a label authored by the native probe. Null for raw or unrecognized labels,
     * which presentation must keep literal. Default keeps older payloads and fixtures source-compatible.
     */
    val labelKind: PlayIntegrityFixTraceLabel? = null,
)

data class PlayIntegrityFixNativeSnapshot(
    val available: Boolean = false,
    val nativeProperties: Map<String, String> = emptyMap(),
    val runtimeTraces: List<PlayIntegrityFixNativeTrace> = emptyList(),
    /**
     * Why this snapshot is or is not usable. [available] alone cannot distinguish "the probe ran and
     * found nothing" from "the probe never ran", so the reason is carried here.
     */
    val collection: NativeCollectionStatus = NativeCollectionStatus.Collected,
) {
    val nativePropertyHitCount: Int
        get() = nativeProperties.values.count { it.isNotBlank() }
}
