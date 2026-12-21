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

import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativeSnapshotCollector

class LSPosedNativeBridge(
    private val collector: NativeSnapshotCollector = NativeSnapshotCollector.Default,
) {

    fun collectSnapshot(): LSPosedNativeSnapshot = collector.collect(
        readPayload = ::nativeCollectSnapshot,
        parse = ::parse,
        unavailable = { status -> LSPosedNativeSnapshot(collection = status) },
    )

    fun collectHeapSnapshot(): LSPosedNativeSnapshot = collector.collect(
        readPayload = ::nativeCollectHeapSnapshot,
        parse = ::parse,
        unavailable = { status -> LSPosedNativeSnapshot(collection = status) },
    )

    fun collectMapsSnapshot(): LSPosedNativeSnapshot = collector.collect(
        readPayload = ::nativeCollectMapsSnapshot,
        parse = ::parse,
        unavailable = { status -> LSPosedNativeSnapshot(collection = status) },
    )

    fun collectArtSnapshot(): LSPosedNativeSnapshot = collector.collect(
        readPayload = ::nativeCollectArtSnapshot,
        parse = ::parse,
        unavailable = { status -> LSPosedNativeSnapshot(collection = status) },
    )

    internal fun mergeSnapshots(
        heap: LSPosedNativeSnapshot,
        maps: LSPosedNativeSnapshot,
        art: LSPosedNativeSnapshot = LSPosedNativeSnapshot(),
    ): LSPosedNativeSnapshot = heap.copy(
        available = heap.available || maps.available || art.available,
        runtimeHeapCaptured = heap.runtimeHeap.captured,
        mapsAvailable = maps.mapsAvailable,
        mapsHitCount = maps.mapsHitCount,
        mapsScannedLines = maps.mapsScannedLines,
        artClassLoaderAvailable = art.available && art.artClassLoaderAvailable,
        artClassLoaderCount = art.artClassLoaderCount,
        artClassLoaderHitCount = art.artClassLoaderHitCount,
        traces = maps.traces + heap.traces + art.traces,
        collection = when {
            heap.available -> heap.collection
            maps.available -> maps.collection
            art.available -> art.collection
            else -> heap.collection
        },
    )

    internal fun parse(raw: String): LSPosedNativeSnapshot {
        if (raw.isBlank()) {
            return LSPosedNativeSnapshot()
        }

        NativePayloadContract.requireKeys(raw, "AVAILABLE")

        var snapshot = LSPosedNativeSnapshot()
        val traces = mutableListOf<LSPosedNativeTrace>()
        val heapEvidenceByIndex = mutableMapOf<Int, LSPosedNativeHeapEvidence>()
        val earlyMatches = mutableListOf<LSPosedNativeHeapEvidence>()

        raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { line ->
                when {
                    line.startsWith("EARLY_HEAP_MATCH=") -> {
                        parseHeapEvidence(line.removePrefix("EARLY_HEAP_MATCH=").split('\t'), 0)
                            ?.let(earlyMatches::add)
                    }

                    line.startsWith("HEAP_MATCH=") -> {
                        val parts = line.removePrefix("HEAP_MATCH=").split('\t')
                        if (parts.size == 8 || parts.size == 9) {
                            val index = parts[0].toIntOrNull()
                            if (index != null && index >= 0)
                                parseHeapEvidence(parts, 1)?.let { heapEvidenceByIndex[index] = it }
                        }
                    }

                    line.startsWith("TRACE=") -> {
                        val parts = line.removePrefix("TRACE=").split('\t', limit = 4)
                        if (parts.size == 4) {
                            traces += LSPosedNativeTrace(
                                group = parts[0],
                                severity = parts[1],
                                label = parts[2].decodeValue(),
                                detail = parts[3].decodeValue(),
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

        return snapshot.copy(
            earlyHeap = snapshot.earlyHeap.copy(
                matches = if (snapshot.earlyHeap.captured) earlyMatches else emptyList(),
            ),
            traces = traces.mapIndexed { index, trace ->
                if (trace.group == "HEAP")
                    trace.copy(heapEvidence = heapEvidenceByIndex[index])
                else trace
            },
        )
    }

    private fun parseHeapEvidence(parts: List<String>, start: Int): LSPosedNativeHeapEvidence? {
        if (parts.size != start + 7 && parts.size != start + 8) return null
        val offset = parts[start + 5].toLongOrNull() ?: return null
        if (offset < 0 || parts[start + 6] !in listOf("0", "1")) return null
        return LSPosedNativeHeapEvidence(
            keyword = parts[start].decodeValue(),
            identifier = parts[start + 1].decodeValue().ifEmpty { null },
            region = parts[start + 2].decodeValue(),
            phase = parts[start + 3].decodeValue(),
            sample = parts[start + 4].decodeValue(),
            regionOffset = offset,
            startupArgumentLike = parts[start + 6] == "1",
            surroundingToken = parts.getOrNull(start + 7)?.decodeValue()?.ifEmpty { null },
        )
    }

    private fun LSPosedNativeSnapshot.applyEntry(
        key: String,
        value: String,
    ): LSPosedNativeSnapshot {
        return when (key) {
            "AVAILABLE" -> copy(available = value.asBool())
            "MAPS_AVAILABLE" -> copy(mapsAvailable = value.asBool())
            "HEAP_AVAILABLE" -> copy(heapAvailable = value.asBool())
            "MAPS_HITS" -> copy(mapsHitCount = value.toIntOrNull() ?: mapsHitCount)
            "MAPS_SCANNED" -> copy(mapsScannedLines = value.toIntOrNull() ?: mapsScannedLines)
            "HEAP_HITS" -> copy(heapHitCount = value.toIntOrNull() ?: heapHitCount)
            "HEAP_SCANNED" -> copy(heapScannedRegions = value.toIntOrNull() ?: heapScannedRegions)
            "ART_CLASSLOADER_AVAILABLE" -> copy(artClassLoaderAvailable = value.asBool())
            "ART_CLASSLOADER_COUNT" -> copy(artClassLoaderCount = value.toIntOrNull()?.coerceAtLeast(0) ?: artClassLoaderCount)
            "ART_CLASSLOADER_HITS" -> copy(artClassLoaderHitCount = value.toIntOrNull()?.coerceAtLeast(0) ?: artClassLoaderHitCount)
            "HEAP_MAPPED_BYTES" -> copy(heapMappedBytes = value.toLongOrNull()?.coerceAtLeast(0) ?: heapMappedBytes)
            "HEAP_RESIDENT_BYTES" -> copy(heapResidentBytes = value.toLongOrNull()?.coerceAtLeast(0) ?: heapResidentBytes)
            "HEAP_READ_BYTES" -> copy(heapReadBytes = value.toLongOrNull()?.coerceAtLeast(0) ?: heapReadBytes)
            "HEAP_BUDGET_EXHAUSTED" -> copy(heapBudgetExhausted = value.asBool())
            "HEAP_COVERAGE_COMPLETE" -> copy(heapCoverageComplete = value.asBool(), heapCoverageKnown = true)
            "HEAP_PHASE" -> copy(heapPhase = value)
            "EARLY_HEAP_CAPTURED" -> copy(earlyHeap = earlyHeap.copy(captured = value.asBool()))
            "EARLY_HEAP_AVAILABLE" -> copy(earlyHeap = earlyHeap.copy(available = value.asBool()))
            "EARLY_HEAP_HITS" -> copy(earlyHeap = earlyHeap.copy(hitCount = value.toIntOrNull() ?: earlyHeap.hitCount))
            "EARLY_HEAP_SCANNED" -> copy(earlyHeap = earlyHeap.copy(scannedRegions = value.toIntOrNull() ?: earlyHeap.scannedRegions))
            "EARLY_HEAP_MAPPED_BYTES" -> copy(earlyHeap = earlyHeap.copy(mappedBytes = value.toLongOrNull()?.coerceAtLeast(0) ?: earlyHeap.mappedBytes))
            "EARLY_HEAP_RESIDENT_BYTES" -> copy(earlyHeap = earlyHeap.copy(residentBytes = value.toLongOrNull()?.coerceAtLeast(0) ?: earlyHeap.residentBytes))
            "EARLY_HEAP_READ_BYTES" -> copy(earlyHeap = earlyHeap.copy(readBytes = value.toLongOrNull()?.coerceAtLeast(0) ?: earlyHeap.readBytes))
            "EARLY_HEAP_BUDGET_EXHAUSTED" -> copy(earlyHeap = earlyHeap.copy(budgetExhausted = value.asBool()))
            "EARLY_HEAP_COVERAGE_COMPLETE" -> copy(earlyHeap = earlyHeap.copy(coverageComplete = value.asBool(), coverageKnown = true))
            else -> this
        }
    }

    private fun String.asBool(): Boolean = NativePayloadCodec.decodeFlag(this)

    private fun String.decodeValue(): String = NativePayloadCodec.decodeValue(this)

    private external fun nativeCollectSnapshot(): String
    private external fun nativeCollectHeapSnapshot(): String
    private external fun nativeCollectMapsSnapshot(): String
    private external fun nativeCollectArtSnapshot(): String
}
