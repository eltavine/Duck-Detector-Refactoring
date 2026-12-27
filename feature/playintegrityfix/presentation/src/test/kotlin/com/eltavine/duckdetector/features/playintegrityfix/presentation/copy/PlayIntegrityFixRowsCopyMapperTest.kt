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

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixGroup
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixPropertyCategory
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixValueKind
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixDetailRowCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PlayIntegrityFixRowsCopyMapperTest {

    @Test
    fun `loading placeholders cover every property category consistency and native row`() {
        val report = loadingReport()

        val properties = PlayIntegrityFixRowsCopyMapper.propertyRows(report)
        assertEquals(
            listOf(
                PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_CONTROL,
                PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_PIXEL,
                PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_DEVICE,
                PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_SECURITY,
            ),
            properties.map { it.label.messageKey() },
        )
        properties.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_PENDING), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.SUPPORT))
            assertTrue(row.detail.isEmpty())
            assertFalse(row.detailMonospace)
        }

        val consistency = PlayIntegrityFixRowsCopyMapper.consistencyRows(report)
        assertEquals(1, consistency.size)
        assertEquals(PlayIntegrityFixCopyKey.ROW_CONSISTENCY_ALIGNMENT, consistency.single().label.messageKey())
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_PENDING), consistency.single().value)
        assertStatus(consistency.single().status, DetectorStatus.info(InfoKind.SUPPORT))
        assertTrue(consistency.single().detailMonospace)

        val native = PlayIntegrityFixRowsCopyMapper.nativeRows(report)
        assertEquals(
            listOf(PlayIntegrityFixCopyKey.ROW_NATIVE_MAPS_TRACE, PlayIntegrityFixCopyKey.ROW_NATIVE_LIBC_RESIDUE),
            native.map { it.label.messageKey() },
        )
        native.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_PENDING), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.SUPPORT))
            assertTrue(row.detailMonospace)
        }
    }

    @Test
    fun `failed placeholders use error values and error info status`() {
        val report = failedReport()

        listOf(
            PlayIntegrityFixRowsCopyMapper.propertyRows(report),
            PlayIntegrityFixRowsCopyMapper.consistencyRows(report),
            PlayIntegrityFixRowsCopyMapper.nativeRows(report),
        ).flatten().forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.ERROR))
            assertTrue(row.detail.isEmpty())
        }
    }

    @Test
    fun `ready property rows sort by category ordinal then canonical label and map each signal`() {
        val legacyOrder = listOf(
            signal(value = "secure", category = PlayIntegrityFixPropertyCategory.SECURITY, label = "a legacy"),
            signal(value = "pixel-z", category = PlayIntegrityFixPropertyCategory.PIXEL, label = "z legacy"),
            signal(value = "control", category = PlayIntegrityFixPropertyCategory.CONTROL, label = "c legacy"),
            signal(value = "pixel-a", category = PlayIntegrityFixPropertyCategory.PIXEL, label = "a legacy"),
        )
        val rows = PlayIntegrityFixRowsCopyMapper.propertyRows(
            readyReport(propertySignals = legacyOrder, nativeAvailable = true),
        )

        assertEquals(
            listOf(UiText.Literal("control"), UiText.Literal("pixel-a"), UiText.Literal("pixel-z"), UiText.Literal("secure")),
            rows.map { it.value },
        )
        assertEquals(
            listOf("c legacy", "a legacy", "z legacy", "a legacy").map { UiText.Literal(it) },
            rows.map { it.label },
        )
        assertEquals(
            listOf(
                PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_CONTROL,
                PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_PIXEL,
                PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_PIXEL,
                PlayIntegrityFixCopyKey.PROPERTY_CATEGORY_SECURITY,
            ),
            rows.map { row ->
                val categoryLine = row.detail[1] as UiText.Message
                val nested = categoryLine.args.single() as com.eltavine.duckdetector.core.copy.TextArg.Nested
                (nested.text as UiText.Message).key as PlayIntegrityFixCopyKey
            },
        )
        assertTrue(PlayIntegrityFixRowsCopyMapper.propertyRows(readyReport()).isEmpty())
    }

    @Test
    fun `ready consistency rows sort by canonical label and keep fully mapped signal details`() {
        val rows = PlayIntegrityFixRowsCopyMapper.consistencyRows(
            readyReport(
                consistencySignals = listOf(
                    signal(
                        id = "b",
                        label = "z mismatch",
                        value = "from-getprop",
                        group = PlayIntegrityFixGroup.CONSISTENCY,
                        severity = PlayIntegrityFixSignalSeverity.WARNING,
                        source = com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSource.GETPROP,
                        detail = "legacy detail",
                        detailMonospace = true,
                    ),
                    signal(id = "a", label = "a mismatch", value = "from-reflection", group = PlayIntegrityFixGroup.CONSISTENCY),
                ),
            ),
        )

        assertEquals(listOf(UiText.Literal("from-reflection"), UiText.Literal("from-getprop")), rows.map { it.value })
        assertStatus(rows[0].status, DetectorStatus.danger())
        assertStatus(rows[1].status, DetectorStatus.warning())
        assertTrue(rows[1].detailMonospace)
        assertEquals(UiText.Literal("legacy detail"), rows[1].detail.last())
        assertTrue(PlayIntegrityFixRowsCopyMapper.consistencyRows(readyReport()).isEmpty())
    }

    @Test
    fun `ready native rows distinguish clean missing coverage from mapped native signals`() {
        val clean = PlayIntegrityFixRowsCopyMapper.nativeRows(readyReport(nativeAvailable = true))
        assertTrue(clean.isEmpty())

        val unavailable = PlayIntegrityFixRowsCopyMapper.nativeRows(readyReport(nativeAvailable = false))
        assertEquals(2, unavailable.size)
        assertEquals(
            listOf(PlayIntegrityFixCopyKey.ROW_NATIVE_MAPS_TRACE, PlayIntegrityFixCopyKey.ROW_NATIVE_LIBC_RESIDUE),
            unavailable.map { it.label.messageKey() },
        )
        unavailable.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.SUPPORT))
            assertTrue(row.detailMonospace)
        }

        val rows = PlayIntegrityFixRowsCopyMapper.nativeRows(
            readyReport(
                nativeAvailable = false,
                nativeSignals = listOf(
                    signal(label = "z trace", value = "second", group = PlayIntegrityFixGroup.NATIVE, detailMonospace = true, valueKind = PlayIntegrityFixValueKind.SET),
                    signal(label = "a trace", value = "first", group = PlayIntegrityFixGroup.NATIVE, detailMonospace = true, valueKind = PlayIntegrityFixValueKind.DANGER),
                ),
            ),
        )
        assertEquals(
            listOf(UiText.Message(PlayIntegrityFixCopyKey.VALUE_DANGER), UiText.Message(PlayIntegrityFixCopyKey.VALUE_SET)),
            rows.map { it.value },
        )
        assertEquals(2, rows.size)
        rows.forEach { row ->
            assertEquals(2, row.detail.size)
            assertTrue(row.detailMonospace)
        }
    }
}
