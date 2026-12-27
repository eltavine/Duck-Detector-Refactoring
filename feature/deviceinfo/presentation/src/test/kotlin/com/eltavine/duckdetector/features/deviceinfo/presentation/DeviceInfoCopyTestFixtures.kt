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

package com.eltavine.duckdetector.features.deviceinfo.presentation

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoEntry
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoField
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoKey
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoReport
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSection
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSectionKind
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoStage
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoValueAvailability

internal val MONOSPACE_FIELDS = setOf(
    DeviceInfoField.FINGERPRINT,
    DeviceInfoField.ABI_LIST,
    DeviceInfoField.ABI_32,
    DeviceInfoField.ABI_64,
    DeviceInfoField.KERNEL,
)

internal fun rawValueFor(field: DeviceInfoField): String {
    return when (field) {
        DeviceInfoField.BRAND -> "raw-brand-品牌"
        DeviceInfoField.MODEL -> "raw-model-型号"
        DeviceInfoField.SDK -> "36"
        DeviceInfoField.RELEASE -> "raw-release-版本"
        else -> "raw-${field.name.lowercase()}"
    }
}

internal fun headerKeyFor(field: DeviceInfoField): DeviceInfoKey? {
    return when (field) {
        DeviceInfoField.BRAND -> DeviceInfoKey.BRAND
        DeviceInfoField.MODEL -> DeviceInfoKey.MODEL
        DeviceInfoField.SDK -> DeviceInfoKey.SDK
        DeviceInfoField.RELEASE -> DeviceInfoKey.ANDROID_RELEASE
        else -> null
    }
}

internal fun entryFor(
    field: DeviceInfoField,
    availability: DeviceInfoValueAvailability = DeviceInfoValueAvailability.AVAILABLE,
    value: String = rawValueFor(field),
): DeviceInfoEntry {
    return DeviceInfoEntry(
        label = "canonical ${field.name}",
        value = value,
        detailMonospace = field in MONOSPACE_FIELDS,
        key = headerKeyFor(field),
        field = field,
        availability = availability,
    )
}

internal fun fullReadyReport(): DeviceInfoReport {
    val sections = DeviceInfoField.entries.chunked(6)
        .zip(DeviceInfoSectionKind.entries)
        .map { (fields, kind) ->
            DeviceInfoSection(kind, fields.map(::entryFor))
        }
    return DeviceInfoReport(DeviceInfoStage.READY, sections)
}

internal fun UiText.collectKeys(into: MutableSet<CopyKey>) {
    when (this) {
        is UiText.Literal -> Unit
        is UiText.Message -> into.add(key)
        is UiText.Plural -> into.add(key)
    }
}
