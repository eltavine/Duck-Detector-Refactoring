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

package com.eltavine.duckdetector.features.memory.domain

/** Typed semantics for a detector method summary, independent of presentation wording. */
sealed interface MemoryMethodSummary {
    data object Mismatch : MemoryMethodSummary
    data object Unavailable : MemoryMethodSummary
    data object Clean : MemoryMethodSummary
    data object HookLike : MemoryMethodSummary
    data object JumpEntry : MemoryMethodSummary
    data object UnsupportedAbi : MemoryMethodSummary
    data object ExternalMismatch : MemoryMethodSummary
    data object CrcMismatch : MemoryMethodSummary
    data class CheckedUnverified(val checked: Int, val unverified: Int) : MemoryMethodSummary
    data class ExternalVerified(val count: Int) : MemoryMethodSummary
    data class InProcClean(val count: Int) : MemoryMethodSummary
    data class Hits(val count: Int) : MemoryMethodSummary
    data object Anomaly : MemoryMethodSummary
    data object Review : MemoryMethodSummary
    data object ObservationPartial : MemoryMethodSummary
    data object Suspicious : MemoryMethodSummary
    data object Observation : MemoryMethodSummary
}

/** Fixed explanatory detail attached to a native memory method. */
enum class MemoryMethodDetail {
    GOT_PLT_RESOLUTION,
    ENTRY_PROLOGUE,
    ELF_TEXT_CRC,
    CROSS_SEGMENT_JUMPS,
    MAPS_SMAPS,
    FD_BACKED_CODE,
    SIGNAL_HANDLERS,
    LOADER_VISIBILITY,
    LOADER_VISIBILITY_NO_VDSO,
    JNI_TABLES_UNAVAILABLE,
}
