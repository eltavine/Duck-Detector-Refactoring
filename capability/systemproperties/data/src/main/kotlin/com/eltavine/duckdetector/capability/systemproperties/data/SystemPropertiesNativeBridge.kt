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

package com.eltavine.duckdetector.capability.systemproperties.data

import com.eltavine.duckdetector.capability.systemproperties.domain.PropAreaFinding
import com.eltavine.duckdetector.capability.systemproperties.domain.PropAreaValueRead
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertiesNativeSnapshot
import com.eltavine.duckdetector.core.native.NativePayloadCodec
import com.eltavine.duckdetector.core.native.NativePayloadContract
import com.eltavine.duckdetector.core.native.NativeSnapshotCollector

public class SystemPropertiesNativeBridge(
    private val collector: NativeSnapshotCollector = NativeSnapshotCollector.Default,
) {

    public fun collectSnapshot(
        propertyNames: Collection<String>,
    ): SystemPropertiesNativeSnapshot {
        if (propertyNames.isEmpty()) {
            return SystemPropertiesNativeSnapshot()
        }
        return collector.collect(
            readPayload = {
                nativeCollectSnapshot(propertyNames.distinct().sorted().toTypedArray())
            },
            parse = ::parse,
            unavailable = { status -> SystemPropertiesNativeSnapshot(collection = status) },
        )
    }

    internal fun parse(
        raw: String,
    ): SystemPropertiesNativeSnapshot {
        if (raw.isBlank()) {
            return SystemPropertiesNativeSnapshot()
        }

        NativePayloadContract.requireKeys(raw, "AVAILABLE")

        var available = false
        val libcProperties = linkedMapOf<String, String>()
        val cmdlineBootParams = linkedMapOf<String, String>()
        val bootconfigBootParams = linkedMapOf<String, String>()
        var rawCmdline = ""
        var rawBootconfig = ""
        var propAreaAvailable = false
        var propAreaContextCount = 0
        var propAreaHoleCount = 0
        var propAreaParseFailures = 0
        val propAreaFindings = mutableListOf<PropAreaFinding>()
        var readOnlyPropertyHandleAvailable = false
        var readOnlyPropertyHandleCheckedCount = 0
        var rawPropertyAreaCount = 0
        val rawPropertyContexts = linkedMapOf<String, Triple<String, Boolean, String>>()
        val rawPropertyValues = mutableMapOf<String, String>()
        val rawPropertyLibcValues = mutableMapOf<String, String>()

        raw.lineSequence()
            .map { it.trimEnd('\r') }
            .filter { it.isNotEmpty() && it.contains('=') }
            .forEach { line ->
                val key = line.substringBefore('=')
                val value = line.substringAfter('=')
                when (key) {
                    "AVAILABLE" -> available = NativePayloadCodec.decodeFlag(value)
                    "PROP" -> {
                        val parts = value.split('|', limit = 2)
                        if (parts.size == 2) {
                            libcProperties[parts[0]] = parts[1].decodeValue()
                        }
                    }

                    "CMDLINE" -> {
                        val parts = value.split('|', limit = 2)
                        if (parts.size == 2) {
                            cmdlineBootParams[parts[0]] = parts[1].decodeValue()
                        }
                    }

                    "BOOTCONFIG" -> {
                        val parts = value.split('|', limit = 2)
                        if (parts.size == 2) {
                            bootconfigBootParams[parts[0]] = parts[1].decodeValue()
                        }
                    }

                    "RAW_CMDLINE" -> rawCmdline = value.decodeValue()
                    "RAW_BOOTCONFIG" -> rawBootconfig = value.decodeValue()
                    "PROP_AREA_AVAILABLE" -> propAreaAvailable = NativePayloadCodec.decodeFlag(value)
                    "PROP_AREA_CONTEXTS" -> propAreaContextCount = value.toIntOrNull() ?: 0
                    "PROP_AREA_PARSE_FAILURES" -> propAreaParseFailures = value.toIntOrNull() ?: 0
                    "PROP_AREA_HOLES" -> propAreaHoleCount = value.toIntOrNull() ?: 0
                    "RO_HANDLE_AVAILABLE" -> readOnlyPropertyHandleAvailable = NativePayloadCodec.decodeFlag(value)
                    "RO_HANDLE_CHECKED" -> readOnlyPropertyHandleCheckedCount = value.toIntOrNull() ?: 0
                    "PROP_AREA_READ_CONTEXTS" -> rawPropertyAreaCount = value.toIntOrNull()?.coerceAtLeast(0) ?: 0
                    "PROP_AREA_READ" -> {
                        val parts = value.split('\t', limit = 4)
                        if (parts.size >= 3 && parts[0].isNotBlank() && parts[1].isNotBlank() &&
                            parts[2] in setOf("0", "1") &&
                            (parts.size == 3 || parts[3].isNotBlank())) {
                            rawPropertyContexts[parts[0].decodeValue()] = Triple(
                                parts[1].decodeValue(), NativePayloadCodec.decodeFlag(parts[2]),
                                parts.getOrElse(3) { parts[0] }.decodeValue(),
                            )
                        }
                    }
                    "PROP_AREA_VALUE", "PROP_AREA_LIBC_VALUE" -> {
                        val parts = value.split('\t', limit = 2)
                        if (parts.size == 2 && parts[0].isNotBlank()) {
                            val values = if (key == "PROP_AREA_VALUE") rawPropertyValues else rawPropertyLibcValues
                            values[parts[0].decodeValue()] = parts[1].decodeValue()
                        }
                    }
                    "PROP_AREA_FINDING", "PROP_AREA_FINDING_V2", "PROP_AREA_OVERLAP" -> {
                        val parts = value.split(if (key == "PROP_AREA_FINDING") '|' else '\t', limit = 3)
                        val holeCount = parts.getOrNull(1)?.toIntOrNull()
                        val context = parts.getOrNull(0).orEmpty().let {
                            if (key == "PROP_AREA_FINDING") it else it.decodeValue()
                        }
                        val detail = parts.getOrNull(2)?.decodeValue().orEmpty()
                        if (parts.size == 3 && context.isNotBlank() && holeCount != null) {
                            propAreaFindings += PropAreaFinding(
                                context = context,
                                holeCount = holeCount,
                                detail = detail,
                                allocationOverlap = key == "PROP_AREA_OVERLAP",
                            )
                        }
                    }
                }
            }

        return SystemPropertiesNativeSnapshot(
            available = available,
            libcProperties = libcProperties,
            cmdlineBootParams = cmdlineBootParams,
            bootconfigBootParams = bootconfigBootParams,
            rawCmdline = rawCmdline,
            rawBootconfig = rawBootconfig,
            propAreaAvailable = propAreaAvailable,
            propAreaContextCount = propAreaContextCount,
            propAreaHoleCount = propAreaHoleCount,
            propAreaParseFailures = propAreaParseFailures,
            propAreaFindings = propAreaFindings,
            readOnlyPropertyHandleAvailable = readOnlyPropertyHandleAvailable,
            readOnlyPropertyHandleCheckedCount = readOnlyPropertyHandleCheckedCount,
            rawPropertyAreaCount = rawPropertyAreaCount,
            rawPropertyReads = rawPropertyContexts.mapNotNull { (property, metadata) ->
                val (context, libcFound, areaProperty) = metadata
                val areaValue = rawPropertyValues[property] ?: return@mapNotNull null
                val libcValue = if (libcFound) {
                    rawPropertyLibcValues[property] ?: return@mapNotNull null
                } else {
                    null
                }
                PropAreaValueRead(property, context, areaValue, libcValue, areaProperty)
            },
        )
    }

    private fun String.decodeValue(): String = NativePayloadCodec.decodeValue(this)

    private external fun nativeCollectSnapshot(propertyNames: Array<String>): String
}
