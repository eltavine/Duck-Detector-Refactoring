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

package com.eltavine.duckdetector.features.memory.data.native

import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativeSnapshotCollector
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingCopy

class MemoryNativeBridge(
    private val collector: NativeSnapshotCollector = NativeSnapshotCollector.Default,
) {

    fun collectSnapshot(installDir: String = "", sdk: Int = 0): MemoryNativeSnapshot = collector.collect(
        readPayload = { nativeCollectSnapshot(installDir, sdk) },
        parse = ::parse,
        unavailable = { status -> MemoryNativeSnapshot(collection = status) },
    )

    internal fun parse(raw: String): MemoryNativeSnapshot {
        if (raw.isBlank()) {
            return MemoryNativeSnapshot()
        }

        NativePayloadContract.requireKeys(raw, "AVAILABLE")

        var snapshot = MemoryNativeSnapshot()
        val findings = mutableListOf<MemoryNativeFinding>()
        val findingCopyWires = mutableMapOf<Int, List<String>>()
        raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { line ->
                when {
                    line.startsWith("FINDING=") || line.startsWith("FINDING_V2=") -> {
                        val explicitCoverage = line.startsWith("FINDING_V2=")
                        val columns = if (explicitCoverage) 6 else 5
                        val parts = line.substringAfter('=').split('\t', limit = columns)
                        if (parts.size == columns) {
                            findings += MemoryNativeFinding(
                                section = parts[0],
                                category = parts[1],
                                label = parts[2],
                                severity = parts[3],
                                detail = parts.last().decodeValue(),
                                coverage = if (!explicitCoverage) MemoryFindingCoverage.UNSPECIFIED
                                else if (parts[4] == "NOT_APPLICABLE") MemoryFindingCoverage.NOT_APPLICABLE
                                else MemoryFindingCoverage.INCOMPLETE,
                            )
                        }
                    }

                    line.startsWith("FINDING_COPY=") -> {
                        val parts = line.removePrefix("FINDING_COPY=").split('\t', limit = 3)
                        val index = parts.firstOrNull()?.toIntOrNull()
                        if (parts.size >= 2 && index != null && index >= 0) {
                            findingCopyWires[index] = listOf(
                                parts[1],
                                parts.getOrElse(2) { "" },
                            )
                        }
                    }

                    line.contains('=') -> {
                        val key = line.substringBefore('=')
                        val value = line.substringAfter('=')
                        snapshot = snapshot.applyEntry(key, value)
                    }
                }
            }
        val typedFindings = findings.mapIndexed { index, finding ->
            finding.withWireCopy(findingCopyWires[index]) ?: finding
        }
        return snapshot.copy(findings = typedFindings)
    }

    private fun MemoryNativeFinding.withWireCopy(wires: List<String>?): MemoryNativeFinding? {
        if (wires == null) return null
        val label = MemoryNativeCopyWire.parse(wires[0].decodeValue()) ?: return null
        val detail = wires[1].decodeValue().takeIf { it.isNotEmpty() }
            ?.let(MemoryNativeCopyWire::parse)
        return copy(copy = MemoryFindingCopy(label = label, detail = detail))
    }

    private fun MemoryNativeSnapshot.applyEntry(
        key: String,
        value: String,
    ): MemoryNativeSnapshot {
        return when (key) {
            "AVAILABLE" -> copy(available = value.asBool())
            "HOOK_CHECKS_RAN" -> copy(hookChecksRan = value.asBool())
            "ENTRY_CHECKS_SUPPORTED" -> copy(entryChecksSupported = value.asBool())
            "GOT_PLT_HOOK" -> copy(gotPltHook = value.asBool())
            "INLINE_HOOK" -> copy(inlineHook = value.asBool())
            "PROLOGUE_MODIFIED" -> copy(prologueModified = value.asBool())
            "TRAMPOLINE" -> copy(trampoline = value.asBool())
            "SUSPICIOUS_JUMP" -> copy(suspiciousJump = value.asBool())
            "ELF_TEXT_MODIFIED" -> copy(elfTextModified = value.asBool())
            "EXTERNAL_VIEW_AVAILABLE" -> copy(externalViewAvailable = value.asBool())
            "EXTERNAL_VIEW_MODIFIED" -> copy(externalViewModified = value.asBool())
            "JUMP_SCAN_SUPPORTED" -> copy(jumpScanSupported = value.asBool())
            "JUMP_SCAN_AVAILABLE" -> copy(jumpScanAvailable = value.asBool())
            "CROSS_SEGMENT_JUMP" -> copy(crossSegmentJump = value.asBool())
            "MODIFIED_FUNCTION_COUNT" -> copy(
                modifiedFunctionCount = value.toIntOrNull() ?: modifiedFunctionCount
            )
            "ELF_TEXT_CHECKED_COUNT" -> copy(
                elfTextCheckedCount = value.toIntOrNull() ?: elfTextCheckedCount
            )
            "ELF_TEXT_UNVERIFIED_COUNT" -> copy(
                elfTextUnverifiedCount = value.toIntOrNull() ?: elfTextUnverifiedCount
            )
            "CROSS_SEGMENT_JUMP_COUNT" -> copy(
                crossSegmentJumpCount = value.toIntOrNull() ?: crossSegmentJumpCount
            )

            "WRITABLE_EXEC" -> copy(writableExec = value.asBool())
            "ANONYMOUS_EXEC" -> copy(anonymousExec = value.asBool())
            "SYSTEM_ANONYMOUS_EXEC" -> copy(systemAnonymousExec = value.asBool())
            "SYSTEM_COPY_MODIFIED" -> copy(systemCopyModified = value.asBool())
            "SYSTEM_COPY_UNVERIFIED" -> copy(systemCopyUnverified = value.asBool())
            "SWAPPED_EXEC" -> copy(swappedExec = value.asBool())
            "SHARED_DIRTY_EXEC" -> copy(sharedDirtyExec = value.asBool())
            "DELETED_SO" -> copy(deletedSo = value.asBool())
            "SUSPICIOUS_MEMFD" -> copy(suspiciousMemfd = value.asBool())
            "EXEC_ASHMEM" -> copy(execAshmem = value.asBool())
            "DEV_ZERO_EXEC" -> copy(devZeroExec = value.asBool())
            "SIGNAL_HANDLER" -> copy(signalHandler = value.asBool())
            "FRIDA_SIGNAL" -> copy(fridaSignal = value.asBool())
            "ANONYMOUS_SIGNAL" -> copy(anonymousSignal = value.asBool())
            "VDSO_CHECKS_RAN" -> copy(vdsoChecksRan = value.asBool())
            "VDSO_REMAPPED" -> copy(vdsoRemapped = value.asBool())
            "VDSO_UNUSUAL_BASE" -> copy(vdsoUnusualBase = value.asBool())
            "DELETED_LIBRARY" -> copy(deletedLibrary = value.asBool())
            "HIDDEN_MODULE" -> copy(hiddenModule = value.asBool())
            "MAPS_ONLY_MODULE" -> copy(mapsOnlyModule = value.asBool())
            "CRITICAL_COUNT" -> copy(criticalCount = value.toIntOrNull() ?: criticalCount)
            "HIGH_COUNT" -> copy(highCount = value.toIntOrNull() ?: highCount)
            "MEDIUM_COUNT" -> copy(mediumCount = value.toIntOrNull() ?: mediumCount)
            "LOW_COUNT" -> copy(lowCount = value.toIntOrNull() ?: lowCount)
            else -> this
        }
    }

    private fun String.asBool(): Boolean = NativePayloadCodec.decodeFlag(this)

    private fun String.decodeValue(): String = NativePayloadCodec.decodeValue(this)

    private external fun nativeCollectSnapshot(installDir: String, sdk: Int): String
}
