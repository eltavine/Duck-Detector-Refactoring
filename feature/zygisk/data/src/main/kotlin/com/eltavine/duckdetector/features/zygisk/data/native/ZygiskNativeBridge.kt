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

import com.eltavine.duckdetector.core.native.DuckDetectorNativeLibrary
import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativeSnapshotCollector
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSimdStackState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskAtexitState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskPthreadKeyState
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskNativeTraceKind

class ZygiskNativeBridge(
    private val collector: NativeSnapshotCollector = NativeSnapshotCollector.Default,
) {

    private val nativeLoaded: Boolean
        get() = DuckDetectorNativeLibrary.isLoaded

    fun isNativeAvailable(): Boolean = nativeLoaded

    fun collectSnapshot(): ZygiskNativeSnapshot = collector.collect(
        readPayload = ::nativeCollectSnapshot,
        parse = ::parse,
        unavailable = { status -> ZygiskNativeSnapshot(collection = status) },
    )

    internal fun parse(raw: String): ZygiskNativeSnapshot {
        if (raw.isBlank()) {
            return ZygiskNativeSnapshot()
        }

        NativePayloadContract.requireKeys(raw, "AVAILABLE")

        var snapshot = ZygiskNativeSnapshot()
        var bridgeFields = 0
        var hasExtractedCount = false
        var hasMetadataDriftKey = false
        val traces = mutableListOf<ZygiskNativeTrace>()
        raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { line ->
                when {
                    line.startsWith("TRACE=") -> {
                        val parts = line.removePrefix("TRACE=").split('\t', limit = 4)
                        if (parts.size == 4) {
                            val label = parts[2].decodeValue()
                            traces += ZygiskNativeTrace(
                                group = parts[0],
                                severity = parts[1],
                                label = label,
                                detail = parts[3].decodeValue(),
                                kind = ZygiskNativeTraceKind.fromLabel(label),
                            )
                        }
                    }

                    line.contains('=') -> {
                        val key = line.substringBefore('=')
                        val value = line.substringAfter('=')
                        if (key == "ZYGISK_BRIDGE") bridgeFields++
                        if (key == "ATEXIT_TABLE_EXTRACTED") hasExtractedCount = true
                        if (key == "ATEXIT_TABLE_METADATA_DRIFT") hasMetadataDriftKey = true
                        snapshot = snapshot.applyEntry(key, value)
                    }
                }
            }
        if (!hasExtractedCount &&
            (snapshot.atexitTable.state == ZygiskAtexitState.COLLECTED ||
                snapshot.atexitTable.state == ZygiskAtexitState.PARTIAL)
        ) {
            snapshot = snapshot.copy(
                atexitTable = snapshot.atexitTable.copy(extractedEntries = snapshot.atexitTable.nullEntries),
            )
        }
        val table = snapshot.atexitTable
        if (table.state == ZygiskAtexitState.COLLECTED || table.state == ZygiskAtexitState.PARTIAL) {
            NativePayloadContract.requireKeys(raw,
                "ATEXIT_TABLE_ENTRIES", "ATEXIT_TABLE_NULLS", "ATEXIT_TABLE_GAPS",
                "ATEXIT_TABLE_CALLBACKS", "ATEXIT_TABLE_DETAIL",
            )
            require(table.state != ZygiskAtexitState.COLLECTED || table.entries > 0) {
                "Evaluated exit-handler coverage requires a nonempty bounded table."
            }
            require(
                table.nullEntries <= table.entries &&
                    table.anchoredGaps <= table.nullEntries / 3 &&
                    table.anonymousCallbacks.toLong() + table.unmappedCallbacks.toLong() <=
                    (table.entries - table.nullEntries).toLong(),
            ) {
                "Contradictory exit-handler counts in native payload."
            }
            if (hasMetadataDriftKey || hasExtractedCount) {
                require(hasExtractedCount && table.metadataDrift == (table.extractedEntries != table.nullEntries)) {
                    "Contradictory exit-handler metadata drift state in native payload."
                }
            }
        }
        val keyTable = snapshot.pthreadKeyTable
        if (keyTable.state == ZygiskPthreadKeyState.COLLECTED ||
            keyTable.state == ZygiskPthreadKeyState.PARTIAL
        ) {
            NativePayloadContract.requireKeys(
                raw,
                "PTHREAD_KEY_ACTIVE", "PTHREAD_KEY_DELETED",
                "PTHREAD_KEY_STALE_UNMAPPED", "PTHREAD_KEY_DANGLING_ACTIVE",
                "PTHREAD_KEY_ANONYMOUS", "PTHREAD_KEY_DETAIL",
            )
            require(keyTable.state != ZygiskPthreadKeyState.COLLECTED || keyTable.activeKeys > 0) {
                "Evaluated pthread_key coverage requires at least one verified active key."
            }
            val totalKeys = keyTable.activeKeys.toLong() + keyTable.deletedKeys.toLong()
            val totalAnomalies = keyTable.staleUnmappedDestructors.toLong() +
                keyTable.danglingActiveDestructors.toLong() +
                keyTable.anonymousDestructors.toLong()
            require(
                totalKeys <= MAX_BIONIC_PTHREAD_KEY_SLOTS.toLong() &&
                    keyTable.staleUnmappedDestructors <= keyTable.deletedKeys &&
                    keyTable.danglingActiveDestructors <= keyTable.activeKeys &&
                    totalAnomalies <= totalKeys,
            ) {
                "Contradictory pthread_key counts in native payload."
            }
        }
        if (snapshot.simdStack.state == ZygiskSimdStackState.COLLECTED) {
            NativePayloadContract.requireKeys(raw, "SIMD_STACK_LOCATORS", "SIMD_STACK_DESCRIPTORS")
            require(snapshot.simdStack.locators > 0 &&
                snapshot.simdStack.descriptors in 0..snapshot.simdStack.locators
            ) { "Contradictory SIMD save-area counts in native payload." }
        } else {
            require(snapshot.simdStack.locators == 0 && snapshot.simdStack.descriptors == 0) {
                "Unevaluated SIMD save area cannot contain evidence counts."
            }
        }
        return snapshot.copy(
            traces = traces,
            zygiskBridge = snapshot.zygiskBridge.takeIf { bridgeFields == 1 },
        )
    }

    private fun ZygiskNativeSnapshot.applyEntry(
        key: String,
        value: String,
    ): ZygiskNativeSnapshot {
        return when (key) {
            "SIMD_STACK_STATE" -> copy(simdStack = simdStack.copy(
                state = ZygiskSimdStackState.entries.firstOrNull { it.name == value }
                    ?: ZygiskSimdStackState.NOT_COLLECTED,
            ))
            "SIMD_STACK_LOCATORS" -> copy(simdStack = simdStack.copy(
                locators = value.toIntOrNull()?.takeIf { it in 0..12288 }
                    ?: throw IllegalArgumentException("Invalid SIMD locator count"),
            ))
            "SIMD_STACK_DESCRIPTORS" -> copy(simdStack = simdStack.copy(
                descriptors = value.toIntOrNull()?.takeIf { it in 0..12288 }
                    ?: throw IllegalArgumentException("Invalid SIMD descriptor count"),
            ))
            "AVAILABLE" -> copy(available = value.asBool())
            "HEAP_AVAILABLE" -> copy(heapAvailable = value.asBool())
            "ZYGISK_BRIDGE" -> copy(zygiskBridge = when (value) {
                "1" -> true
                "0" -> false
                else -> null
            })
            "TRACER_PID" -> copy(tracerPid = value.toIntOrNull()?.takeIf { it >= 0 } ?: -1)
            "STRONG_HITS" -> copy(strongHitCount = value.toIntOrNull() ?: strongHitCount)
            "HEURISTIC_HITS" -> copy(heuristicHitCount = value.toIntOrNull() ?: heuristicHitCount)
            "SOLIST_HITS" -> copy(solistHitCount = value.toIntOrNull() ?: solistHitCount)
            "SOLIST_ACCOUNTING_STATE" -> copy(solistAccounting = solistAccounting.copy(
                state = when (value) {
                    "EVALUATED" -> ZygiskSolistAccountingState.EVALUATED
                    "PARTIAL" -> ZygiskSolistAccountingState.PARTIAL
                    "UNAVAILABLE" -> ZygiskSolistAccountingState.UNAVAILABLE
                    else -> ZygiskSolistAccountingState.NOT_EVALUATED
                },
            ))
            "SOLIST_COUNTERS_EVALUATED" -> copy(solistAccounting = solistAccounting.copy(
                countersEvaluated = value.asBool(),
            ))
            "SOLIST_ALLOCATOR_EVALUATED" -> copy(solistAccounting = solistAccounting.copy(
                allocatorEvaluated = value.asBool(),
            ))
            "SOLIST_DLPI_ADDS" -> copy(solistAccounting = solistAccounting.copy(
                dlpiAdds = value.toLongOrNull()?.takeIf { it >= 0L } ?: solistAccounting.dlpiAdds,
            ))
            "SOLIST_DLPI_SUBS" -> copy(solistAccounting = solistAccounting.copy(
                dlpiSubs = value.toLongOrNull()?.takeIf { it >= 0L } ?: solistAccounting.dlpiSubs,
            ))
            "SOLIST_OBSERVED_ENTRIES" -> copy(solistAccounting = solistAccounting.copy(
                observedEntries = value.toIntOrNull()?.takeIf { it >= 0 } ?: solistAccounting.observedEntries,
            ))
            "SOLIST_MATCHED_BLOCKS" -> copy(solistAccounting = solistAccounting.copy(
                matchedBlocks = value.toIntOrNull()?.takeIf { it >= 0 } ?: solistAccounting.matchedBlocks,
            ))
            "SOLIST_UNFILLED_HOLES" -> copy(solistAccounting = solistAccounting.copy(
                unfilledHoles = value.toLongOrNull()?.takeIf { it >= 0L } ?: solistAccounting.unfilledHoles,
            ))
            "SOLIST_RECLAIMED_BLOCKS" -> copy(solistAccounting = solistAccounting.copy(
                reclaimedBlocks = value.toLongOrNull()?.takeIf { it >= 0L } ?: solistAccounting.reclaimedBlocks,
            ))
            "SOLIST_ACCOUNTING_REASON" -> copy(solistAccounting = solistAccounting.copy(
                reason = value.decodeValue(),
            ))
            "VMAP_HITS" -> copy(vmapHitCount = value.toIntOrNull() ?: vmapHitCount)
            "ATEXIT_HITS" -> copy(atexitHitCount = value.toIntOrNull() ?: atexitHitCount)
            "ATEXIT_TABLE_STATE" -> copy(atexitTable = atexitTable.copy(
                state = when (value) {
                    "COLLECTED" -> ZygiskAtexitState.COLLECTED
                    "UNSUPPORTED" -> ZygiskAtexitState.UNSUPPORTED
                    "UNAVAILABLE" -> ZygiskAtexitState.UNAVAILABLE
                    "PERMISSION_DENIED" -> ZygiskAtexitState.PERMISSION_DENIED
                    "BUSY" -> ZygiskAtexitState.BUSY
                    "INVALID" -> ZygiskAtexitState.INVALID
                    "PARTIAL" -> ZygiskAtexitState.PARTIAL
                    else -> ZygiskAtexitState.NOT_COLLECTED
                },
            ))
            "ATEXIT_TABLE_DUMPABLE" -> copy(atexitTable = atexitTable.copy(
                dumpable = value.toIntOrNull()?.takeIf { it in 0..2 } ?: -1,
            ))
            "ATEXIT_TABLE_ENTRIES" -> copy(atexitTable = atexitTable.copy(entries = value.toCount()))
            "ATEXIT_TABLE_NULLS" -> copy(atexitTable = atexitTable.copy(nullEntries = value.toCount()))
            "ATEXIT_TABLE_EXTRACTED" -> copy(atexitTable = atexitTable.copy(extractedEntries = value.toCount()))
            "ATEXIT_TABLE_GAPS" -> copy(atexitTable = atexitTable.copy(anchoredGaps = value.toCount()))
            "ATEXIT_TABLE_CALLBACKS" -> copy(atexitTable = atexitTable.copy(anonymousCallbacks = value.toCount()))
            "ATEXIT_TABLE_UNMAPPED_CALLBACKS" -> copy(atexitTable = atexitTable.copy(unmappedCallbacks = value.toCount()))
            "ATEXIT_TABLE_METADATA_DRIFT" -> copy(atexitTable = atexitTable.copy(metadataDrift = value.asBool()))
            "ATEXIT_TABLE_DETAIL" -> copy(atexitTable = atexitTable.copy(detail = value.decodeValue()))
            "PTHREAD_KEY_HITS" -> copy(pthreadKeyHitCount = value.toIntOrNull() ?: pthreadKeyHitCount)
            "PTHREAD_KEY_STATE" -> copy(pthreadKeyTable = pthreadKeyTable.copy(
                state = when (value) {
                    "COLLECTED" -> ZygiskPthreadKeyState.COLLECTED
                    "UNSUPPORTED" -> ZygiskPthreadKeyState.UNSUPPORTED
                    "UNAVAILABLE" -> ZygiskPthreadKeyState.UNAVAILABLE
                    "PERMISSION_DENIED" -> ZygiskPthreadKeyState.PERMISSION_DENIED
                    "INVALID" -> ZygiskPthreadKeyState.INVALID
                    "PARTIAL" -> ZygiskPthreadKeyState.PARTIAL
                    else -> ZygiskPthreadKeyState.NOT_COLLECTED
                },
            ))
            "PTHREAD_KEY_DUMPABLE" -> copy(pthreadKeyTable = pthreadKeyTable.copy(
                dumpable = value.toIntOrNull()?.takeIf { it in 0..2 } ?: -1,
            ))
            "PTHREAD_KEY_ACTIVE" -> copy(pthreadKeyTable = pthreadKeyTable.copy(activeKeys = value.toCount()))
            "PTHREAD_KEY_DELETED" -> copy(pthreadKeyTable = pthreadKeyTable.copy(deletedKeys = value.toCount()))
            "PTHREAD_KEY_STALE_UNMAPPED" -> copy(pthreadKeyTable = pthreadKeyTable.copy(
                staleUnmappedDestructors = value.toCount(),
            ))
            "PTHREAD_KEY_DANGLING_ACTIVE" -> copy(pthreadKeyTable = pthreadKeyTable.copy(
                danglingActiveDestructors = value.toCount(),
            ))
            "PTHREAD_KEY_ANONYMOUS" -> copy(pthreadKeyTable = pthreadKeyTable.copy(
                anonymousDestructors = value.toCount(),
            ))
            "PTHREAD_KEY_DETAIL" -> copy(pthreadKeyTable = pthreadKeyTable.copy(detail = value.decodeValue()))
            "SMAPS_HITS" -> copy(smapsHitCount = value.toIntOrNull() ?: smapsHitCount)
            "NAMESPACE_HITS" -> copy(namespaceHitCount = value.toIntOrNull() ?: namespaceHitCount)
            "LINKER_HOOK_HITS" -> copy(
                linkerHookHitCount = value.toIntOrNull() ?: linkerHookHitCount
            )

            "HEAP_HITS" -> copy(heapHitCount = value.toIntOrNull() ?: heapHitCount)
            "THREAD_HITS" -> copy(threadHitCount = value.toIntOrNull() ?: threadHitCount)
            "FD_HITS" -> copy(fdHitCount = value.toIntOrNull() ?: fdHitCount)
            else -> this
        }
    }

    private fun String.asBool(): Boolean = NativePayloadCodec.decodeFlag(this)

    private fun String.toCount(): Int = requireNotNull(toIntOrNull()?.takeIf { it >= 0 }) {
        "Invalid native table count in payload."
    }

    private fun String.decodeValue(): String = NativePayloadCodec.decodeValue(this)

    private external fun nativeCollectSnapshot(): String

    private companion object {
        const val MAX_BIONIC_PTHREAD_KEY_SLOTS = 130
    }
}
