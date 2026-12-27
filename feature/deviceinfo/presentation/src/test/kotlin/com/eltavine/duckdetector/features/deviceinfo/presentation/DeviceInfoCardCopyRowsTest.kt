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

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoEntry
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoField
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoKey
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoReport
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSection
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSectionKind
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoStage
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoValueAvailability
import com.eltavine.duckdetector.features.deviceinfo.presentation.copy.DeviceInfoCopyKey
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceInfoCardCopyRowsTest {

    private val mapper = DeviceInfoCardCopyMapper()

    @Test
    fun `every typed field maps to its own localized label while raw values stay literal`() {
        val copy = mapper.map(fullReadyReport())
        val fieldsByKind = DeviceInfoField.entries.chunked(6)

        assertEquals(DeviceInfoSectionKind.entries.size, copy.sections.size)
        copy.sections.forEachIndexed { index, section ->
            val kind = DeviceInfoSectionKind.entries[index]
            val fields = fieldsByKind[index]
            assertEquals(kind, section.kind)
            assertEquals(message(sectionKey(kind)), section.title)
            assertEquals(fields.size, section.rows.size)
            fields.zip(section.rows).forEach { (field, row) ->
                assertEquals("label for $field", message(fieldKey(field)), row.label)
                assertEquals("value for $field", UiText.Literal(rawValueFor(field)), row.value)
                assertEquals("monospace for $field", field in MONOSPACE_FIELDS, row.detailMonospace)
            }
        }
        val fieldLabels = copy.sections.flatMap { it.rows }.map { it.label }
        assertEquals(DeviceInfoField.entries.size, fieldLabels.toSet().size)
    }

    @Test
    fun `availability flag controls placeholder instead of parsing value text`() {
        val entries = listOf(
            DeviceInfoEntry("Brand", "Google", field = DeviceInfoField.BRAND),
            DeviceInfoEntry("Model", "Unavailable", field = DeviceInfoField.MODEL),
            DeviceInfoEntry(
                "Device",
                "stale raw value",
                field = DeviceInfoField.DEVICE,
                availability = DeviceInfoValueAvailability.UNAVAILABLE,
            ),
            DeviceInfoEntry("Legacy Custom", " raw legacy ", detailMonospace = true),
            DeviceInfoEntry("Empty", "", field = DeviceInfoField.PRODUCT),
        )
        val report = DeviceInfoReport(
            DeviceInfoStage.READY,
            listOf(DeviceInfoSection(DeviceInfoSectionKind.CONTEXT, entries)),
        )
        val rows = mapper.map(report).sections.single().rows

        assertEquals(message(DeviceInfoCopyKey.LABEL_BRAND), rows[0].label)
        assertEquals(UiText.Literal("Google"), rows[0].value)
        assertEquals(message(DeviceInfoCopyKey.LABEL_MODEL), rows[1].label)
        assertEquals(UiText.Literal("Unavailable"), rows[1].value)
        assertEquals(message(DeviceInfoCopyKey.LABEL_DEVICE), rows[2].label)
        assertEquals(message(DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE), rows[2].value)
        assertEquals(UiText.Literal("Legacy Custom"), rows[3].label)
        assertEquals(UiText.Literal(" raw legacy "), rows[3].value)
        assertEquals(true, rows[3].detailMonospace)
        assertEquals(UiText.Literal(""), rows[4].value)
        assertEquals(false, rows[4].detailMonospace)
    }

    @Test
    fun `header facts use typed key lookup and localized labels not raw row labels`() {
        val report = DeviceInfoReport(
            DeviceInfoStage.READY,
            listOf(
                DeviceInfoSection(
                    DeviceInfoSectionKind.IDENTITY,
                    listOf(
                        DeviceInfoEntry("Localized brand row", "Raw Brand", key = DeviceInfoKey.BRAND),
                        DeviceInfoEntry("Localized model row", "Raw Model", key = DeviceInfoKey.MODEL),
                        DeviceInfoEntry("Localized release row", "Raw Android", key = DeviceInfoKey.ANDROID_RELEASE),
                        DeviceInfoEntry("Localized sdk row", "36", key = DeviceInfoKey.SDK),
                    ),
                ),
            ),
        )
        val facts = mapper.map(report).headerFacts

        val expected = listOf(
            Triple(DeviceInfoHeaderFact.BRAND, DeviceInfoCopyKey.LABEL_BRAND, "Raw Brand"),
            Triple(DeviceInfoHeaderFact.MODEL, DeviceInfoCopyKey.LABEL_MODEL, "Raw Model"),
            Triple(DeviceInfoHeaderFact.ANDROID, DeviceInfoCopyKey.LABEL_ANDROID, "Raw Android"),
            Triple(DeviceInfoHeaderFact.SDK, DeviceInfoCopyKey.LABEL_SDK, "36"),
        )
        expected.zip(facts).forEach { (want, actual) ->
            assertEquals(want.first, actual.fact)
            assertEquals(message(want.second), actual.label)
            assertEquals(UiText.Literal(want.third), actual.value)
        }
    }

    @Test
    fun `header unavailable flag and missing key both render localized unavailable placeholder`() {
        val report = DeviceInfoReport(
            DeviceInfoStage.READY,
            listOf(
                DeviceInfoSection(
                    DeviceInfoSectionKind.IDENTITY,
                    listOf(
                        DeviceInfoEntry(
                            "Brand",
                            "stale raw",
                            key = DeviceInfoKey.BRAND,
                            availability = DeviceInfoValueAvailability.UNAVAILABLE,
                        ),
                        DeviceInfoEntry("Model", "Raw Model", key = DeviceInfoKey.MODEL),
                    ),
                ),
            ),
        )
        val byFact = mapper.map(report).headerFacts.associateBy { it.fact }

        assertEquals(message(DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE), byFact.getValue(DeviceInfoHeaderFact.BRAND).value)
        assertEquals(UiText.Literal("Raw Model"), byFact.getValue(DeviceInfoHeaderFact.MODEL).value)
        assertEquals(
            message(DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE),
            byFact.getValue(DeviceInfoHeaderFact.ANDROID).value,
        )
        assertEquals(
            message(DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE),
            byFact.getValue(DeviceInfoHeaderFact.SDK).value,
        )
    }

    @Test
    fun `header lookup still prefers a typed keyed entry when stage is loading or failed`() {
        val loading = DeviceInfoReport(
            DeviceInfoStage.LOADING,
            listOf(
                DeviceInfoSection(
                    DeviceInfoSectionKind.IDENTITY,
                    listOf(DeviceInfoEntry("Brand", "present during loading", key = DeviceInfoKey.BRAND)),
                ),
            ),
        )
        val failed = DeviceInfoReport(
            DeviceInfoStage.FAILED,
            listOf(
                DeviceInfoSection(
                    DeviceInfoSectionKind.ANDROID,
                    listOf(DeviceInfoEntry("Release", "present after failure", key = DeviceInfoKey.ANDROID_RELEASE)),
                ),
            ),
        )

        val loadingFacts = mapper.map(loading).headerFacts.associateBy { it.fact }
        assertEquals(UiText.Literal("present during loading"), loadingFacts.getValue(DeviceInfoHeaderFact.BRAND).value)
        assertEquals(
            message(DeviceInfoCopyKey.PLACEHOLDER_PENDING),
            loadingFacts.getValue(DeviceInfoHeaderFact.MODEL).value,
        )

        val failedFacts = mapper.map(failed).headerFacts.associateBy { it.fact }
        assertEquals(UiText.Literal("present after failure"), failedFacts.getValue(DeviceInfoHeaderFact.ANDROID).value)
        assertEquals(
            message(DeviceInfoCopyKey.PLACEHOLDER_ERROR),
            failedFacts.getValue(DeviceInfoHeaderFact.SDK).value,
        )
    }

    private fun message(key: DeviceInfoCopyKey): UiText = UiText.Message(key)

    private fun sectionKey(kind: DeviceInfoSectionKind): DeviceInfoCopyKey {
        return when (kind) {
            DeviceInfoSectionKind.IDENTITY -> DeviceInfoCopyKey.SECTION_IDENTITY
            DeviceInfoSectionKind.BUILD -> DeviceInfoCopyKey.SECTION_BUILD
            DeviceInfoSectionKind.ANDROID -> DeviceInfoCopyKey.SECTION_ANDROID
            DeviceInfoSectionKind.RUNTIME -> DeviceInfoCopyKey.SECTION_RUNTIME
            DeviceInfoSectionKind.CONTEXT -> DeviceInfoCopyKey.SECTION_CONTEXT
        }
    }

    private fun fieldKey(field: DeviceInfoField): DeviceInfoCopyKey {
        return when (field) {
            DeviceInfoField.BRAND -> DeviceInfoCopyKey.LABEL_BRAND
            DeviceInfoField.MANUFACTURER -> DeviceInfoCopyKey.LABEL_MANUFACTURER
            DeviceInfoField.MODEL -> DeviceInfoCopyKey.LABEL_MODEL
            DeviceInfoField.DEVICE -> DeviceInfoCopyKey.LABEL_DEVICE
            DeviceInfoField.PRODUCT -> DeviceInfoCopyKey.LABEL_PRODUCT
            DeviceInfoField.BOARD -> DeviceInfoCopyKey.LABEL_BOARD
            DeviceInfoField.HARDWARE -> DeviceInfoCopyKey.LABEL_HARDWARE
            DeviceInfoField.BOOTLOADER -> DeviceInfoCopyKey.LABEL_BOOTLOADER
            DeviceInfoField.FINGERPRINT -> DeviceInfoCopyKey.LABEL_FINGERPRINT
            DeviceInfoField.BUILD_ID -> DeviceInfoCopyKey.LABEL_BUILD_ID
            DeviceInfoField.INCREMENTAL -> DeviceInfoCopyKey.LABEL_INCREMENTAL
            DeviceInfoField.BUILD_TYPE -> DeviceInfoCopyKey.LABEL_BUILD_TYPE
            DeviceInfoField.TAGS -> DeviceInfoCopyKey.LABEL_TAGS
            DeviceInfoField.BUILD_USER -> DeviceInfoCopyKey.LABEL_BUILD_USER
            DeviceInfoField.BUILD_HOST -> DeviceInfoCopyKey.LABEL_BUILD_HOST
            DeviceInfoField.SDK -> DeviceInfoCopyKey.LABEL_SDK
            DeviceInfoField.RELEASE -> DeviceInfoCopyKey.LABEL_RELEASE
            DeviceInfoField.CODENAME -> DeviceInfoCopyKey.LABEL_CODENAME
            DeviceInfoField.SECURITY_PATCH -> DeviceInfoCopyKey.LABEL_SECURITY_PATCH
            DeviceInfoField.PREVIEW_SDK -> DeviceInfoCopyKey.LABEL_PREVIEW_SDK
            DeviceInfoField.PRIMARY_ABI -> DeviceInfoCopyKey.LABEL_PRIMARY_ABI
            DeviceInfoField.ABI_LIST -> DeviceInfoCopyKey.LABEL_ABI_LIST
            DeviceInfoField.ABI_32 -> DeviceInfoCopyKey.LABEL_32_BIT_ABIS
            DeviceInfoField.ABI_64 -> DeviceInfoCopyKey.LABEL_64_BIT_ABIS
            DeviceInfoField.KERNEL -> DeviceInfoCopyKey.LABEL_KERNEL
            DeviceInfoField.LOCALE -> DeviceInfoCopyKey.LABEL_LOCALE
            DeviceInfoField.TIME_ZONE -> DeviceInfoCopyKey.LABEL_TIME_ZONE
            DeviceInfoField.RESOLUTION -> DeviceInfoCopyKey.LABEL_RESOLUTION
            DeviceInfoField.DENSITY -> DeviceInfoCopyKey.LABEL_DENSITY
            DeviceInfoField.REFRESH_RATE -> DeviceInfoCopyKey.LABEL_REFRESH_RATE
        }
    }
}
