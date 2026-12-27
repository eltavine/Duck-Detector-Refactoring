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

package com.eltavine.duckdetector.features.memory.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodDetail
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodSummary

internal fun MemoryFindingSeverity.copyKey(): MemoryCopyKey = when (this) {
    MemoryFindingSeverity.CRITICAL -> MemoryCopyKey.VALUE_CRITICAL
    MemoryFindingSeverity.HIGH -> MemoryCopyKey.VALUE_HIGH
    MemoryFindingSeverity.MEDIUM -> MemoryCopyKey.VALUE_REVIEW
    MemoryFindingSeverity.LOW -> MemoryCopyKey.VALUE_LOW
}

internal fun MemoryMethod.copyKey(): MemoryCopyKey = when (this) {
    MemoryMethod.GOT_PLT_RESOLUTION -> MemoryCopyKey.METHOD_GOT_PLT_RESOLUTION
    MemoryMethod.ENTRY_PROLOGUE -> MemoryCopyKey.METHOD_ENTRY_PROLOGUE
    MemoryMethod.ELF_TEXT_CRC -> MemoryCopyKey.METHOD_ELF_TEXT_CRC
    MemoryMethod.CROSS_SEGMENT_JUMPS -> MemoryCopyKey.METHOD_CROSS_SEGMENT_JUMPS
    MemoryMethod.MAPS_SMAPS -> MemoryCopyKey.METHOD_MAPS_SMAPS
    MemoryMethod.FD_BACKED_CODE -> MemoryCopyKey.METHOD_FD_BACKED_CODE
    MemoryMethod.SIGNAL_HANDLERS -> MemoryCopyKey.METHOD_SIGNAL_HANDLERS
    MemoryMethod.LOADER_VISIBILITY -> MemoryCopyKey.METHOD_LOADER_VISIBILITY
    MemoryMethod.JNI_TABLES -> MemoryCopyKey.METHOD_JNI_TABLES
}

internal fun MemoryMethodDetail.copyKey(): MemoryCopyKey = when (this) {
    MemoryMethodDetail.GOT_PLT_RESOLUTION -> MemoryCopyKey.METHOD_DETAIL_GOT_PLT_RESOLUTION
    MemoryMethodDetail.ENTRY_PROLOGUE -> MemoryCopyKey.METHOD_DETAIL_ENTRY_PROLOGUE
    MemoryMethodDetail.ELF_TEXT_CRC -> MemoryCopyKey.METHOD_DETAIL_ELF_TEXT_CRC
    MemoryMethodDetail.CROSS_SEGMENT_JUMPS -> MemoryCopyKey.METHOD_DETAIL_CROSS_SEGMENT_JUMPS
    MemoryMethodDetail.MAPS_SMAPS -> MemoryCopyKey.METHOD_DETAIL_MAPS_SMAPS
    MemoryMethodDetail.FD_BACKED_CODE -> MemoryCopyKey.METHOD_DETAIL_FD_BACKED_CODE
    MemoryMethodDetail.SIGNAL_HANDLERS -> MemoryCopyKey.METHOD_DETAIL_SIGNAL_HANDLERS
    MemoryMethodDetail.LOADER_VISIBILITY -> MemoryCopyKey.METHOD_DETAIL_LOADER_VISIBILITY
    MemoryMethodDetail.LOADER_VISIBILITY_NO_VDSO -> MemoryCopyKey.METHOD_DETAIL_LOADER_VISIBILITY_NO_VDSO
    MemoryMethodDetail.JNI_TABLES_UNAVAILABLE -> MemoryCopyKey.METHOD_DETAIL_JNI_TABLES_UNAVAILABLE
}

internal fun MemoryExecRegionKind.copyKey(): MemoryCopyKey = when (this) {
    MemoryExecRegionKind.CORE_SYSTEM_ELF -> MemoryCopyKey.REGION_CORE_SYSTEM_ELF
    MemoryExecRegionKind.TRAMPOLINE_SLAB -> MemoryCopyKey.REGION_TRAMPOLINE_SLAB
    MemoryExecRegionKind.JIT_CODE_CACHE -> MemoryCopyKey.REGION_JIT_CODE_CACHE
    MemoryExecRegionKind.FD_OR_MEMFD_EXEC -> MemoryCopyKey.REGION_FD_OR_MEMFD_EXEC
}

internal fun MemoryMethodSummary.toUiText(): UiText = when (this) {
    MemoryMethodSummary.Mismatch -> UiText.Message(MemoryCopyKey.VALUE_MISMATCH)
    MemoryMethodSummary.Unavailable -> UiText.Message(MemoryCopyKey.VALUE_UNAVAILABLE)
    MemoryMethodSummary.Clean -> UiText.Message(MemoryCopyKey.VALUE_CLEAN)
    MemoryMethodSummary.HookLike -> UiText.Message(MemoryCopyKey.SUMMARY_VALUE_HOOK_LIKE)
    MemoryMethodSummary.JumpEntry -> UiText.Message(MemoryCopyKey.SUMMARY_VALUE_JUMP_ENTRY)
    MemoryMethodSummary.UnsupportedAbi -> UiText.Message(MemoryCopyKey.SUMMARY_VALUE_UNSUPPORTED_ABI)
    MemoryMethodSummary.ExternalMismatch -> UiText.Message(MemoryCopyKey.SUMMARY_VALUE_EXTERNAL_MISMATCH)
    MemoryMethodSummary.CrcMismatch -> UiText.Message(MemoryCopyKey.SUMMARY_VALUE_CRC_MISMATCH)
    is MemoryMethodSummary.CheckedUnverified -> UiText.Message(
        MemoryCopyKey.SUMMARY_VALUE_CHECKED_UNVERIFIED,
        listOf(TextArg.Count(checked.toLong()), TextArg.Count(unverified.toLong())),
    )
    is MemoryMethodSummary.ExternalVerified -> UiText.Message(
        MemoryCopyKey.SUMMARY_VALUE_EXT_VERIFIED,
        listOf(TextArg.Count(count.toLong())),
    )
    is MemoryMethodSummary.InProcClean -> UiText.Message(
        MemoryCopyKey.SUMMARY_VALUE_IN_PROC_CLEAN,
        listOf(TextArg.Count(count.toLong())),
    )
    is MemoryMethodSummary.Hits -> UiText.Plural(
        MemoryCopyKey.PLURAL_HITS,
        count.toLong(),
        listOf(TextArg.Count(count.toLong())),
    )
    MemoryMethodSummary.Anomaly -> UiText.Message(MemoryCopyKey.SUMMARY_VALUE_ANOMALY)
    MemoryMethodSummary.Review -> UiText.Message(MemoryCopyKey.VALUE_REVIEW)
    MemoryMethodSummary.ObservationPartial -> UiText.Message(MemoryCopyKey.SUMMARY_VALUE_OBSERVATION_PARTIAL)
    MemoryMethodSummary.Suspicious -> UiText.Message(MemoryCopyKey.SUMMARY_VALUE_SUSPICIOUS)
    MemoryMethodSummary.Observation -> UiText.Message(MemoryCopyKey.SUMMARY_VALUE_OBSERVATION)
}
