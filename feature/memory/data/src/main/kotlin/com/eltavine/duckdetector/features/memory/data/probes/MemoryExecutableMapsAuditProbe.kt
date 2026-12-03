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

package com.eltavine.duckdetector.features.memory.data.probes

import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionEntry
import com.eltavine.duckdetector.features.memory.domain.MemoryExecRegionKind
import com.eltavine.duckdetector.features.memory.domain.MemoryIntegrityAudit
import java.io.File

/**
 * Kotlin-side audit of `/proc/self/maps` executable topology and `/proc/self/status` tracer state.
 *
 * Classifies core system ELF `.text` mappings (`libc.so`, `libart.so`, `linker`), distinguishes
 * sub-256 KiB anonymous `r-x` trampoline slabs from ART JIT code caches, notes AOT runtime engines
 * (`libflutter.so`, `libapp.so`), and inventories executable `memfd:` / `ashmem` mappings for the
 * Memory inspector UI.
 */
class MemoryExecutableMapsAuditProbe(
    private val mapsFile: File = File("/proc/self/maps"),
    private val statusFile: File = File("/proc/self/status"),
) {

    fun run(): MemoryIntegrityAudit {
        val mapsLines = runCatching { mapsFile.readLines() }.getOrNull()
            ?: return MemoryIntegrityAudit(available = false)
        val statusLines = runCatching { statusFile.readLines() }.getOrElse { emptyList() }
        return evaluate(mapsLines, statusLines)
    }

    internal fun evaluate(
        mapsLines: List<String>,
        statusLines: List<String> = emptyList(),
    ): MemoryIntegrityAudit {
        var aotEngineDetected = false
        mapsLines.forEach { line ->
            if (line.contains("/libflutter.so") || line.contains("/libapp.so")) {
                aotEngineDetected = true
            }
        }

        val entries = mutableListOf<MemoryExecRegionEntry>()
        val seenCorePaths = linkedSetOf<String>()
        var monitoredCoreElfCount = 0
        var smallAnonExecSlabCount = 0
        var jitCodeCacheCount = 0
        var memfdOrAshmemExecCount = 0

        mapsLines.forEach { rawLine ->
            val parsed = parseMapLine(rawLine) ?: return@forEach
            if (!parsed.isExecutable) return@forEach

            val path = parsed.path
            val baseName = path.substringAfterLast('/')
            val sizeKiB = ((parsed.end - parsed.start) / 1024UL).coerceAtLeast(1UL)
            val rangeSummary = "0x${parsed.start.toString(16)}-0x${parsed.end.toString(16)} · ${sizeKiB} KiB · ${parsed.perms}"

            when {
                isCoreSystemLibrary(path, baseName) -> {
                    if (seenCorePaths.add(path)) {
                        monitoredCoreElfCount++
                    }
                    if (entries.count { it.kind == MemoryExecRegionKind.CORE_SYSTEM_ELF } < MAX_GROUP_ENTRIES) {
                        entries += MemoryExecRegionEntry(
                            kind = MemoryExecRegionKind.CORE_SYSTEM_ELF,
                            title = baseName,
                            summary = "$rangeSummary · $path",
                        )
                    }
                }

                isJitCacheMapping(path) -> {
                    jitCodeCacheCount++
                    if (entries.count { it.kind == MemoryExecRegionKind.JIT_CODE_CACHE } < MAX_JIT_ENTRIES) {
                        entries += MemoryExecRegionEntry(
                            kind = MemoryExecRegionKind.JIT_CODE_CACHE,
                            title = path.ifBlank { "ART JIT cache" },
                            summary = rangeSummary,
                        )
                    }
                }

                isMemfdOrAshmemMapping(path) -> {
                    memfdOrAshmemExecCount++
                    if (entries.count { it.kind == MemoryExecRegionKind.FD_OR_MEMFD_EXEC } < MAX_GROUP_ENTRIES) {
                        entries += MemoryExecRegionEntry(
                            kind = MemoryExecRegionKind.FD_OR_MEMFD_EXEC,
                            title = path,
                            summary = rangeSummary,
                        )
                    }
                }

                parsed.isAnonymousOrBracketed && path != "[vdso]" && path != "[uprobes]" -> {
                    val sizeBytes = parsed.end - parsed.start
                    if (sizeBytes < TRAMPOLINE_SLAB_MAX_BYTES) {
                        smallAnonExecSlabCount++
                        if (entries.count { it.kind == MemoryExecRegionKind.TRAMPOLINE_SLAB } < MAX_GROUP_ENTRIES) {
                            entries += MemoryExecRegionEntry(
                                kind = MemoryExecRegionKind.TRAMPOLINE_SLAB,
                                title = path.ifBlank { "[anonymous r-x]" },
                                summary = rangeSummary,
                            )
                        }
                    } else {
                        jitCodeCacheCount++
                        if (entries.count { it.kind == MemoryExecRegionKind.JIT_CODE_CACHE } < MAX_JIT_ENTRIES) {
                            entries += MemoryExecRegionEntry(
                                kind = MemoryExecRegionKind.JIT_CODE_CACHE,
                                title = path.ifBlank { "[anonymous >=256 KiB]" },
                                summary = rangeSummary,
                            )
                        }
                    }
                }
            }
        }

        val tracerPid = statusLines
            .firstOrNull { it.startsWith("TracerPid:") }
            ?.substringAfter(':')
            ?.trim()
            ?.toIntOrNull()
            ?: 0

        return MemoryIntegrityAudit(
            available = true,
            monitoredCoreElfCount = monitoredCoreElfCount,
            smallAnonExecSlabCount = smallAnonExecSlabCount,
            jitCodeCacheCount = jitCodeCacheCount,
            memfdOrAshmemExecCount = memfdOrAshmemExecCount,
            aotEngineDetected = aotEngineDetected,
            tracerPid = tracerPid,
            entries = entries,
        )
    }

    private data class ParsedMapLine(
        val start: ULong,
        val end: ULong,
        val perms: String,
        val inode: ULong,
        val path: String,
    ) {
        val isExecutable: Boolean
            get() = perms.length >= 3 && perms[2] == 'x'

        val isAnonymousOrBracketed: Boolean
            get() = inode == 0UL && (path.isEmpty() || path.startsWith("["))
    }

    private fun parseMapLine(line: String): ParsedMapLine? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null
        val tokens = trimmed.split(WHITESPACE_REGEX, limit = 6)
        if (tokens.size < 5) return null
        val dash = tokens[0].indexOf('-')
        if (dash <= 0) return null
        val start = tokens[0].substring(0, dash).toULongOrNull(16) ?: return null
        val end = tokens[0].substring(dash + 1).toULongOrNull(16) ?: return null
        if (end <= start) return null
        val inode = tokens[4].toULongOrNull() ?: 0UL
        val path = if (tokens.size >= 6) tokens[5].trim() else ""
        return ParsedMapLine(
            start = start,
            end = end,
            perms = tokens[1],
            inode = inode,
            path = path,
        )
    }

    private fun isCoreSystemLibrary(path: String, baseName: String): Boolean {
        if (path.contains("(deleted)")) return false
        val inSystemPrefix = path.startsWith("/apex/") || path.startsWith("/system/")
        if (!inSystemPrefix) return false
        return baseName == "libc.so" ||
            baseName == "libart.so" ||
            baseName == "linker64" ||
            baseName == "linker"
    }

    private fun isJitCacheMapping(path: String): Boolean {
        val lowered = path.lowercase()
        return lowered.contains("jit-cache") ||
            lowered.contains("jit-code-cache") ||
            lowered.contains("data-code-cache") ||
            lowered.contains("jit-zygote-cache")
    }

    private fun isMemfdOrAshmemMapping(path: String): Boolean {
        return path.startsWith("/memfd:") ||
            path.startsWith("memfd:") ||
            path.startsWith("/dev/ashmem")
    }

    private companion object {
        private val WHITESPACE_REGEX = Regex("\\s+")
        private val TRAMPOLINE_SLAB_MAX_BYTES: ULong = 262_144uL
        private const val MAX_GROUP_ENTRIES = 12
        private const val MAX_JIT_ENTRIES = 4
    }
}
