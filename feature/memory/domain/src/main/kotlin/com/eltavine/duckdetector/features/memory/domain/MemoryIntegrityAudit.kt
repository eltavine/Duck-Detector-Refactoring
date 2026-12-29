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

enum class MemoryExecRegionKind(
    val label: String,
) {
    CORE_SYSTEM_ELF("Core system ELF"),
    TRAMPOLINE_SLAB("Anonymous r-x slab (<256 KiB)"),
    JIT_CODE_CACHE("ART / JIT code cache"),
    FD_OR_MEMFD_EXEC("FD / memfd executable"),
}

data class MemoryExecRegionEntry(
    val kind: MemoryExecRegionKind,
    val title: String,
    val summary: String,
    val titleKind: MemoryExecRegionTitleKind = MemoryExecRegionTitleKind.OBSERVED,
)

/** Whether [MemoryExecRegionEntry.title] is observed evidence or the fixed unnamed-slab label. */
enum class MemoryExecRegionTitleKind {
    /** A path, basename or bracketed mapping name taken from `/proc/self/maps`. */
    OBSERVED,

    /** The mapping had no name; the title is the fixed anonymous-r-x descriptor. */
    ANONYMOUS_RX,
}

data class MemoryIntegrityAudit(
    val available: Boolean = false,
    val monitoredCoreElfCount: Int = 0,
    val smallAnonExecSlabCount: Int = 0,
    val jitCodeCacheCount: Int = 0,
    val memfdOrAshmemExecCount: Int = 0,
    val entries: List<MemoryExecRegionEntry> = emptyList(),
)
