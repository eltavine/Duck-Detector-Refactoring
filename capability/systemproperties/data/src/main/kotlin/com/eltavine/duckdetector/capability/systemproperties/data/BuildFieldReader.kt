/*
 * Copyright 2026 Duck Apps Contributor
 * SPDX-License-Identifier: Apache-2.0
 */

package com.eltavine.duckdetector.capability.systemproperties.data

import android.os.Build
import org.lsposed.hiddenapibypass.HiddenApiBypass

/** Reads selected Build fields without adding process-wide hidden API exemptions */
public fun readBuildFields(names: Collection<String>): Map<String, Result<String?>> = buildMap {
    for ((prefix, type) in listOf("Build." to Build::class.java, "Build.VERSION." to Build.VERSION::class.java)) {
        val requested = names.filter { it.substringBeforeLast('.') + "." == prefix }.toSet()
        if (requested.isEmpty()) continue
        val fields = runCatching { HiddenApiBypass.getStaticFields(type) }
        if (fields.isFailure) {
            requested.forEach { put(it, Result.failure(requireNotNull(fields.exceptionOrNull()))) }
            continue
        }
        for (field in fields.getOrThrow()) {
            val name = prefix + field.name
            if (name !in requested) continue
            put(name, runCatching {
                field.isAccessible = true
                buildFieldText(field.get(null))
            })
        }
    }
}

/** Reads the hidden @TestApi field without adding process-wide hidden API exemptions. */
public fun readBuildManufacturerForAttestation(): Result<String?> =
    readBuildFields(listOf("Build.MANUFACTURER_FOR_ATTESTATION"))["Build.MANUFACTURER_FOR_ATTESTATION"]
        ?: Result.success(null)

internal fun buildFieldText(value: Any?): String? = when (value) {
    null -> null
    is String -> value
    is Int, is Long, is Boolean -> value.toString()
    is Array<*> -> value.map { it as String }.joinToString(",")
    is Set<*> -> value.map { it as String }.sorted().joinToString(",")
    else -> error("Unsupported Build field type")
}
