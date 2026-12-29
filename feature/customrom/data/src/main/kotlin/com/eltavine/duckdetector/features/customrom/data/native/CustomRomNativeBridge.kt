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

package com.eltavine.duckdetector.features.customrom.data.native

import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativeSnapshotCollector
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFindingDetail
import com.eltavine.duckdetector.features.customrom.domain.CustomRomLabel
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationCopy
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationDetail
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationKind
import com.eltavine.duckdetector.features.customrom.domain.PropAreaHoleRange
import com.eltavine.duckdetector.features.customrom.domain.ResourceMapDevice

class CustomRomNativeBridge(
    private val collector: NativeSnapshotCollector = NativeSnapshotCollector.Default,
) {

    fun collectSnapshot(): CustomRomNativeSnapshot = collector.collect(
        readPayload = ::nativeCollectSnapshot,
        parse = ::parse,
        unavailable = { status -> CustomRomNativeSnapshot(collection = status) },
    )

    internal fun parse(raw: String): CustomRomNativeSnapshot {
        if (raw.isBlank()) {
            return CustomRomNativeSnapshot()
        }

        NativePayloadContract.requireKeys(raw, "AVAILABLE")

        var available = false
        var propertyAreaAvailable = false
        var propertyAreaContextCount = 0
        var propertyAreaAnomalyCount = 0
        var propertyAreaItemCount = 0
        var propertyAreaParseFailures = 0
        val propertyAreaOverlapContexts = mutableListOf<String>()
        var symbolScanAvailable = false
        val platformFiles = mutableListOf<CustomRomFinding>()
        val modificationFindings = mutableListOf<CustomRomModificationFinding>()
        val resourceInjectionFindings = mutableListOf<CustomRomFinding>()
        val recoveryScripts = mutableListOf<String>()
        val policyFindings = mutableListOf<CustomRomFinding>()
        val overlayFindings = mutableListOf<CustomRomFinding>()
        val symbolFindings = mutableListOf<CustomRomFinding>()
        var pendingModificationIndex: Int? = null
        var pendingMapIndex: Int? = null

        raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && it.contains('=') }
            .forEach { line ->
                val key = line.substringBefore('=')
                val value = line.substringAfter('=')
                if (key != "MODIFICATION_META") pendingModificationIndex = null
                if (key != "MAP_META") pendingMapIndex = null
                when (key) {
                    "AVAILABLE" -> available = NativePayloadCodec.decodeFlag(value)
                    "PROPAREA_AVAILABLE" -> propertyAreaAvailable = NativePayloadCodec.decodeFlag(value)
                    "PROPAREA_CONTEXTS" -> propertyAreaContextCount = value.toIntOrNull() ?: 0
                    "PROPAREA_AREA_ANOMALIES",
                    "PROPAREA_AREA_COUNT" -> propertyAreaAnomalyCount = value.toIntOrNull() ?: 0

                    "PROPAREA_ITEM_ANOMALIES",
                    "PROPAREA_ITEM_COUNT" -> propertyAreaItemCount = value.toIntOrNull() ?: 0
                    "PROPAREA_PARSE_FAILURES" -> propertyAreaParseFailures = value.toIntOrNull() ?: 0
                    "PROPAREA_OVERLAP" -> propertyAreaOverlapContexts += value.decodeValue()
                    "SYMBOL_AVAILABLE" -> symbolScanAvailable = NativePayloadCodec.decodeFlag(value)
                    "PLATFORM" -> parseFinding(value)?.let(platformFiles::add)
                    "MODIFICATION" -> parseModificationFinding(value)?.let {
                        modificationFindings += it
                        pendingModificationIndex = modificationFindings.lastIndex
                    }
                    "MODIFICATION_META" -> {
                        val index = pendingModificationIndex
                        val copy = parseModificationMeta(value)
                        if (copy != null && index != null && index in modificationFindings.indices) {
                            modificationFindings[index] = modificationFindings[index].copy(copy = copy)
                        }
                        pendingModificationIndex = null
                    }
                    "MAP" -> parseMapFinding(value)?.let {
                        resourceInjectionFindings += it
                        pendingMapIndex = resourceInjectionFindings.lastIndex
                    }
                    "MAP_META" -> {
                        val index = pendingMapIndex
                        val detail = parseMapMeta(value)
                        if (detail != null && index != null && index in resourceInjectionFindings.indices) {
                            resourceInjectionFindings[index] =
                                resourceInjectionFindings[index].copy(detailCopy = detail)
                        }
                        pendingMapIndex = null
                    }
                    "SCRIPT" -> if (value.isNotBlank()) recoveryScripts += value
                    "POLICY" -> parsePolicyFinding(value)?.let(policyFindings::add)
                    "OVERLAY" -> parseFinding(value)?.let(overlayFindings::add)
                    "SYMBOL" -> parseSymbolFinding(value)?.let(symbolFindings::add)
                }
            }

        return CustomRomNativeSnapshot(
            available = available,
            propertyAreaAvailable = propertyAreaAvailable,
            propertyAreaContextCount = propertyAreaContextCount,
            propertyAreaAnomalyCount = propertyAreaAnomalyCount,
            propertyAreaItemCount = propertyAreaItemCount,
            propertyAreaParseFailures = propertyAreaParseFailures,
            propertyAreaOverlapContexts = propertyAreaOverlapContexts,
            symbolScanAvailable = symbolScanAvailable,
            platformFiles = platformFiles,
            modificationFindings = modificationFindings,
            resourceInjectionFindings = resourceInjectionFindings,
            recoveryScripts = recoveryScripts,
            policyFindings = policyFindings,
            overlayFindings = overlayFindings,
            symbolFindings = symbolFindings,
        )
    }

    private fun parseFinding(raw: String): CustomRomFinding? {
        val parts = raw.split('|')
        if (parts.size < 2) {
            return null
        }
        return CustomRomFinding(
            romName = parts[0],
            signal = parts[1].substringAfterLast('/'),
            detail = parts[1],
        )
    }

    private fun parsePolicyFinding(raw: String): CustomRomFinding? {
        val parts = raw.split('|')
        if (parts.size < 3) {
            return null
        }
        if (parts.size >= 4) {
            val policyFile = parts[1]
            val hits = parts[3].toIntOrNull()
            return CustomRomFinding(
                romName = parts[0],
                signal = parts[2],
                detail = "${parts[1]} (${parts[3]} hits)",
                detailCopy = hits?.let { CustomRomFindingDetail.PolicyHits(policyFile, it) },
            )
        }
        val hits = parts[2].toIntOrNull()
        return CustomRomFinding(
            romName = parts[0],
            signal = parts[1].substringAfterLast('/'),
            detail = "${parts[1]} (${parts[2]} hits)",
            detailCopy = hits?.let { CustomRomFindingDetail.PolicyHits(parts[1], it) },
        )
    }

    private fun parseSymbolFinding(raw: String): CustomRomFinding? {
        val parts = raw.split('|', limit = 3)
        if (parts.size < 3) {
            return null
        }
        return CustomRomFinding(
            romName = parts[0],
            signal = parts[1],
            detail = parts[2],
            romLabel = labelForProducerName(parts[0], CustomRomLabel.NATIVE_SYMBOL_TRACE),
        )
    }

    private fun parseModificationFinding(raw: String): CustomRomModificationFinding? {
        val parts = raw.split('|', limit = 4)
        if (parts.size < 4) {
            return null
        }
        return CustomRomModificationFinding(
            category = parts[0].decodeValue(),
            signal = parts[1].decodeValue(),
            summary = parts[2].decodeValue(),
            detail = parts[3].decodeValue(),
        )
    }

    private fun parseMapFinding(raw: String): CustomRomFinding? {
        val parts = raw.split('|', limit = 3)
        if (parts.size < 3) {
            return null
        }
        return CustomRomFinding(
            romName = parts[0],
            signal = parts[1],
            detail = parts[2].decodeValue(),
            romLabel = labelForProducerName(parts[0], CustomRomLabel.MODIFIED_SYSTEM),
        )
    }

    private fun parseModificationMeta(raw: String): CustomRomModificationCopy? {
        val parts = raw.split('|')
        if (parts.size < 4) return null
        val kind = when (parts[0]) {
            "prop-area" -> CustomRomModificationKind.PROP_AREA
            "prop-serial" -> CustomRomModificationKind.PROP_SERIAL
            "prop-tail" -> CustomRomModificationKind.PROP_TAIL
            else -> return null
        }
        val context = parts[1].decodeValue()
        val holeCount = parts[2].toIntOrNull()?.takeIf { it >= 0 } ?: return null
        val rangeCount = parts[3].toIntOrNull()?.takeIf { it >= 0 } ?: return null
        val ranges = if (parts.size >= 4 + rangeCount) {
            (0 until rangeCount).mapNotNull { index ->
                val range = parts[4 + index].split(':')
                val offset = range.getOrNull(0)?.toLongOrNull()?.takeIf { it >= 0 } ?: return@mapNotNull null
                val length = range.getOrNull(1)?.toLongOrNull()?.takeIf { it >= 0 } ?: return@mapNotNull null
                PropAreaHoleRange(offset.toString(16), length)
            }
        } else {
            null
        }
        val detail = when {
            kind == CustomRomModificationKind.PROP_TAIL && context.isNotEmpty() ->
                CustomRomModificationDetail.ResidualPropTail(context)
            kind == CustomRomModificationKind.PROP_AREA && holeCount > 0 &&
                ranges != null && ranges.size == rangeCount && ranges.isNotEmpty() ->
                CustomRomModificationDetail.PropAreaHoles(context, holeCount, ranges)
            else -> null
        }
        return CustomRomModificationCopy(kind, detail)
    }

    private fun parseMapMeta(raw: String): CustomRomFindingDetail.ResourceMapInjection? {
        val parts = raw.split('|')
        val deviceCount = parts.getOrNull(0)?.toIntOrNull()?.takeIf { it >= 0 } ?: return null
        if (parts.size != 1 + deviceCount * 2) return null
        val devices = (0 until deviceCount).map { index ->
            val count = parts[1 + index * 2].toIntOrNull()?.takeIf { it >= 0 } ?: return null
            ResourceMapDevice(parts[2 + index * 2].decodeValue(), count)
        }
        return CustomRomFindingDetail.ResourceMapInjection(deviceCount, devices)
    }

    private fun labelForProducerName(rawName: String, label: CustomRomLabel): CustomRomLabel? =
        rawName.takeIf { it == label.canonicalProducerName }?.let { label }

    private val CustomRomLabel.canonicalProducerName: String
        get() = when (this) {
            CustomRomLabel.MODIFIED_SYSTEM -> "Modified System"
            CustomRomLabel.NATIVE_SYMBOL_TRACE -> "Native symbol trace"
            else -> ""
        }

    private fun String.decodeValue(): String {
        return replace("\\n", "\n")
            .replace("\\r", "\r")
            .replace("\\u007c", "|")
    }

    private external fun nativeCollectSnapshot(): String
}
