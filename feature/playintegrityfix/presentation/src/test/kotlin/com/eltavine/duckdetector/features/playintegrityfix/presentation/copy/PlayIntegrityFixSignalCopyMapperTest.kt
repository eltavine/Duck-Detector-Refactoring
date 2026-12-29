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

package com.eltavine.duckdetector.features.playintegrityfix.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixGroup
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixPropertyCategory
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalDetailKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalLabel
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSource
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSourceReading
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixValueKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PlayIntegrityFixSignalCopyMapperTest {

    @Test
    fun `every catalogued signal label maps to its own copy key`() {
        PlayIntegrityFixSignalLabel.entries.forEach { kind ->
            val row = PlayIntegrityFixSignalCopyMapper.copy(
                signal(labelKind = kind, label = "canonical technical label"),
            )
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.valueOf("LABEL_${kind.name}")), row.label)
        }
    }

    @Test
    fun `uncatalogued signal label stays a verbatim literal`() {
        val raw = "GMS spoof — 未分类 / raw"
        val row = PlayIntegrityFixSignalCopyMapper.copy(signal(label = raw, labelKind = null))
        assertEquals(UiText.Literal(raw), row.label)
    }

    @Test
    fun `source mismatch label wraps the localized catalogued property name`() {
        val row = PlayIntegrityFixSignalCopyMapper.copy(
            signal(
                label = "Spoofed model source mismatch",
                mismatchLabelKind = PlayIntegrityFixSignalLabel.SPOOFED_MODEL,
            ),
        )

        assertEquals(
            UiText.Message(
                PlayIntegrityFixCopyKey.LABEL_SOURCE_MISMATCH,
                listOf(TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.LABEL_SPOOFED_MODEL))),
            ),
            row.label,
        )
    }

    @Test
    fun `value kinds choose localized badges while raw values stay literal and bounded`() {
        assertEquals(
            UiText.Literal("123456789012345678"),
            PlayIntegrityFixSignalCopyMapper.copy(signal(value = "123456789012345678")).value,
        )
        assertEquals(
            UiText.Literal("12345678901234567…"),
            PlayIntegrityFixSignalCopyMapper.copy(signal(value = "1234567890123456789")).value,
        )
        assertEquals(
            UiText.Literal("原始值 with 中文\nline"),
            PlayIntegrityFixSignalCopyMapper.copy(signal(value = "原始值 with 中文\nline".take(17))).value,
        )
        assertEquals(
            UiText.Message(PlayIntegrityFixCopyKey.VALUE_SET),
            PlayIntegrityFixSignalCopyMapper.copy(signal(value = "secret", valueKind = PlayIntegrityFixValueKind.SET)).value,
        )
        assertEquals(
            UiText.Message(PlayIntegrityFixCopyKey.VALUE_MISMATCH),
            PlayIntegrityFixSignalCopyMapper.copy(signal(valueKind = PlayIntegrityFixValueKind.MISMATCH)).value,
        )
        assertEquals(
            UiText.Message(PlayIntegrityFixCopyKey.VALUE_DANGER),
            PlayIntegrityFixSignalCopyMapper.copy(signal(valueKind = PlayIntegrityFixValueKind.DANGER)).value,
        )
        assertEquals(
            UiText.Message(PlayIntegrityFixCopyKey.VALUE_REVIEW),
            PlayIntegrityFixSignalCopyMapper.copy(signal(valueKind = PlayIntegrityFixValueKind.REVIEW)).value,
        )
    }

    @Test
    fun `severity maps to status and detail monospace is forwarded`() {
        val danger = PlayIntegrityFixSignalCopyMapper.copy(
            signal(severity = PlayIntegrityFixSignalSeverity.DANGER, detailMonospace = true),
        )
        assertStatus(danger.status, DetectorStatus.danger())
        assertTrue(danger.detailMonospace)

        val warning = PlayIntegrityFixSignalCopyMapper.copy(
            signal(severity = PlayIntegrityFixSignalSeverity.WARNING, detailMonospace = false),
        )
        assertStatus(warning.status, DetectorStatus.warning())
        assertEquals(false, warning.detailMonospace)
    }

    @Test
    fun `raw detail receives source and category messages before the literal payload`() {
        val row = PlayIntegrityFixSignalCopyMapper.copy(
            signal(
                group = PlayIntegrityFixGroup.PROPERTIES,
                category = PlayIntegrityFixPropertyCategory.SECURITY,
                source = PlayIntegrityFixSource.GETPROP,
                detail = "raw=payload\nsecond line",
            ),
        )

        assertEquals(
            listOf(
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_SOURCE,
                    listOf(TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.SOURCE_GETPROP))),
                ),
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_CATEGORY,
                    listOf(TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_SECURITY))),
                ),
                UiText.Literal("raw=payload\nsecond line"),
            ),
            row.detail,
        )
    }

    @Test
    fun `native group omits the property category line`() {
        val row = PlayIntegrityFixSignalCopyMapper.copy(
            signal(
                group = PlayIntegrityFixGroup.NATIVE,
                category = PlayIntegrityFixPropertyCategory.PIXEL,
                source = PlayIntegrityFixSource.NATIVE_MAPS,
                detail = "libproduct.so loaded at 0x7f00",
            ),
        )

        assertEquals(2, row.detail.size)
        assertEquals(
            UiText.Message(PlayIntegrityFixCopyKey.DETAIL_SOURCE, listOf(TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.SOURCE_NATIVE_MAPS)))),
            row.detail[0],
        )
        assertEquals(UiText.Literal("libproduct.so loaded at 0x7f00"), row.detail[1])
    }

    @Test
    fun `every source and property category has a typed copy binding`() {
        PlayIntegrityFixSource.entries.forEach { source ->
            val row = PlayIntegrityFixSignalCopyMapper.copy(signal(source = source, group = PlayIntegrityFixGroup.CONSISTENCY))
            assertEquals(
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_SOURCE,
                    listOf(TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.valueOf("SOURCE_${source.name}")))),
                ),
                row.detail[0],
            )
        }
        PlayIntegrityFixPropertyCategory.entries.forEach { category ->
            val row = PlayIntegrityFixSignalCopyMapper.copy(
                signal(group = PlayIntegrityFixGroup.CONSISTENCY, category = category),
            )
            assertEquals(
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_CATEGORY,
                    listOf(TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.valueOf("PROPERTY_CATEGORY_${category.name}")))),
                ),
                row.detail[1],
            )
        }
    }

    @Test
    fun `property detail composes typed preferred source raw value and source count`() {
        val rawValue = "Pixel 9\nPro — 原始"
        val row = PlayIntegrityFixSignalCopyMapper.copy(
            signal(
                group = PlayIntegrityFixGroup.PROPERTIES,
                category = PlayIntegrityFixPropertyCategory.PIXEL,
                source = PlayIntegrityFixSource.JVM,
                detail = "ignored legacy detail",
                detailKind = PlayIntegrityFixSignalDetailKind.PROPERTY,
                propertyName = "ro.product.model",
                rawValue = rawValue,
                nonEmptySourceCount = 2,
            ),
        )

        assertEquals(
            listOf(
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_SOURCE,
                    listOf(TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.SOURCE_JVM))),
                ),
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_CATEGORY,
                    listOf(TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_PIXEL))),
                ),
                UiText.Literal("ro.product.model"),
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_PREFERRED_SOURCE,
                    listOf(TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.SOURCE_JVM))),
                ),
                UiText.Message(PlayIntegrityFixCopyKey.DETAIL_VALUE, listOf(TextArg.Literal(rawValue))),
                UiText.Message(PlayIntegrityFixCopyKey.DETAIL_NON_EMPTY_SOURCES, listOf(TextArg.Count(2))),
            ),
            row.detail,
        )

        val singleSource = PlayIntegrityFixSignalCopyMapper.copy(
            signal(
                detailKind = PlayIntegrityFixSignalDetailKind.PROPERTY,
                propertyName = "ro.build.fingerprint",
                rawValue = "",
                nonEmptySourceCount = 1,
            ),
        )
        assertEquals(5, singleSource.detail.size)
        assertEquals(
            UiText.Message(PlayIntegrityFixCopyKey.DETAIL_VALUE, listOf(TextArg.Literal(""))),
            singleSource.detail[4],
        )
    }

    @Test
    fun `incomplete property detail keeps the raw legacy detail`() {
        val missingName = PlayIntegrityFixSignalCopyMapper.copy(
            signal(
                detail = "raw legacy property detail",
                detailKind = PlayIntegrityFixSignalDetailKind.PROPERTY,
                propertyName = null,
                rawValue = "value",
            ),
        )
        assertEquals(UiText.Literal("raw legacy property detail"), missingName.detail.last())
        assertEquals(3, missingName.detail.size)

        val missingValue = PlayIntegrityFixSignalCopyMapper.copy(
            signal(
                detail = "raw legacy property detail",
                detailKind = PlayIntegrityFixSignalDetailKind.PROPERTY,
                propertyName = "ro.product.model",
                rawValue = null,
            ),
        )
        assertEquals(UiText.Literal("raw legacy property detail"), missingValue.detail.last())
        assertEquals(3, missingValue.detail.size)
    }

    @Test
    fun `source values detail preserves every reading next to its localized source`() {
        val readings = PlayIntegrityFixSource.entries.mapIndexed { index, source ->
            PlayIntegrityFixSourceReading(source = source, value = "raw-value-$index\n\u0000end")
        }
        val row = PlayIntegrityFixSignalCopyMapper.copy(
            signal(
                group = PlayIntegrityFixGroup.CONSISTENCY,
                category = PlayIntegrityFixPropertyCategory.DEVICE,
                source = PlayIntegrityFixSource.REFLECTION,
                detail = "ignored legacy detail",
                detailKind = PlayIntegrityFixSignalDetailKind.SOURCE_VALUES,
                propertyName = "ro.product.device",
                sourceReadings = readings,
            ),
        )

        assertEquals(UiText.Literal("ro.product.device"), row.detail[2])
        assertEquals(readings.size, row.detail.size - 3)
        readings.forEachIndexed { index, reading ->
            assertEquals(
                UiText.Message(
                    PlayIntegrityFixCopyKey.DETAIL_SOURCE_VALUE,
                    listOf(
                        TextArg.Nested(UiText.Message(PlayIntegrityFixCopyKey.valueOf("SOURCE_${reading.source.name}"))),
                        TextArg.Literal(reading.value),
                    ),
                ),
                row.detail[index + 3],
            )
        }
    }

    @Test
    fun `source values without a property name and raw kinds never parse the legacy detail`() {
        val missingName = PlayIntegrityFixSignalCopyMapper.copy(
            signal(
                detail = "GMS spoof -> raw",
                detailKind = PlayIntegrityFixSignalDetailKind.SOURCE_VALUES,
                propertyName = null,
                sourceReadings = listOf(PlayIntegrityFixSourceReading(PlayIntegrityFixSource.GETPROP, "Pixel")),
            ),
        )
        assertEquals(UiText.Literal("GMS spoof -> raw"), missingName.detail.last())
        assertEquals(3, missingName.detail.size)

        val rawKind = PlayIntegrityFixSignalCopyMapper.copy(
            signal(
                detail = "raw detail kept",
                detailKind = PlayIntegrityFixSignalDetailKind.RAW,
                propertyName = "ro.product.model",
                rawValue = "Pixel",
                sourceReadings = listOf(PlayIntegrityFixSourceReading(PlayIntegrityFixSource.GETPROP, "Pixel")),
            ),
        )
        assertEquals(UiText.Literal("raw detail kept"), rawKind.detail.last())
        assertEquals(3, rawKind.detail.size)
    }
}
