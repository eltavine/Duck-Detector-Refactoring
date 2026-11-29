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

package com.eltavine.duckdetector.features.systemproperties.data.repository

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertiesNativeSnapshot
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySource
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodOutcome
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodResult

internal fun buildRawPropertySignals(
    snapshot: SystemPropertiesNativeSnapshot,
): List<SystemPropertySignal> {
    return snapshot.rawPropertyReads.filter { it.areaValue != it.libcValue }.map { read ->
        SystemPropertySignal(
            property = "${read.property} [prop area]",
            description = "Mapped property value differs from libc",
            value = "Mismatch",
            category = SystemPropertyCategory.PROPERTY_CONSISTENCY,
            severity = SystemPropertySeverity.DANGER,
            source = SystemPropertySource.NATIVE_LIBC,
            detail = "Mapped area (${read.context}): \"${read.areaValue}\"\n" +
                    (if (read.areaProperty != read.property) "Area property: ${read.areaProperty}\n" else "") +
                    "Native libc: ${read.libcValue?.let { "\"$it\"" } ?: "<missing>"}",
        )
    }
}

internal fun buildRawPropertyMethod(
    snapshot: SystemPropertiesNativeSnapshot,
): SystemPropertiesMethodResult {
    val mismatches = snapshot.rawPropertyReads.count { it.areaValue != it.libcValue }
    return SystemPropertiesMethodResult(
        label = "Mapped property values",
        summary = when {
            mismatches > 0 -> "$mismatches mismatch(es)"
            snapshot.rawPropertyReads.isNotEmpty() -> "${snapshot.rawPropertyReads.size} checked"
            else -> "Unavailable"
        },
        outcome = when {
            mismatches > 0 -> SystemPropertiesMethodOutcome.DANGER
            snapshot.rawPropertyReads.isNotEmpty() -> SystemPropertiesMethodOutcome.CLEAN
            else -> SystemPropertiesMethodOutcome.SUPPORT
        },
        detail = "Compares values from ${snapshot.rawPropertyAreaCount} independently mapped property area(s) with libc. " +
                "Unreadable areas, invalid data, and values changing during the check are skipped.",
    )
}
