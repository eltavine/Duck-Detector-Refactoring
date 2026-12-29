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

package com.eltavine.duckdetector.features.sui.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.sui.domain.SuiDetailArg
import com.eltavine.duckdetector.features.sui.domain.SuiDetailKind
import com.eltavine.duckdetector.features.sui.domain.SuiFixedLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalDetail
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.domain.SuiSignalLabel
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.toDetectorStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SuiCardCopySectionsTest {
    private val mapper = SuiCardCopyMapper()
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val danger = DetectorStatus.danger()

    @Test
    fun `sections follow domain order omit empty groups and retain report row order`() {
        val reversed = SuiSignalGroup.entries.reversed().map { group ->
            signal(label = "first-$group", group = group)
        }
        val binderSignals = listOf(signal(label = "binder-second", group = SuiSignalGroup.BINDER), signal(label = "binder-first", group = SuiSignalGroup.BINDER))
        val copy = mapper.map(ready(reversed.filterNot { it.group == SuiSignalGroup.BINDER } + binderSignals))
        assertEquals(SuiSignalGroup.entries, copy.sections.map { it.group })
        copy.sections.forEach { assertEquals(sectionLabel(it.group), it.title) }
        assertEquals(
            listOf("binder-second", "binder-first"),
            copy.sections.single { it.group == SuiSignalGroup.BINDER }.rows.map { (it.label as UiText.Literal).value },
        )
        assertEquals(listOf(SuiCopyKey.FACT_COVERAGE, SuiCopyKey.ROW_SIGNALS), copy.sections.single { it.group == SuiSignalGroup.COVERAGE }.rows.drop(1).map { (it.label as UiText.Message).key })
        val partial = mapper.map(ready(listOf(signal(group = SuiSignalGroup.PACKAGES))))
        assertEquals(listOf(SuiSignalGroup.PACKAGES, SuiSignalGroup.COVERAGE), partial.sections.map { it.group })
    }

    @Test
    fun `signal row uses typed semantics and legacy text remains literal`() {
        val semantic = SuiSignal(
            label = "canonical Binder label",
            detail = "canonical Binder detail",
            state = SuiSignalState.DETECTED,
            group = SuiSignalGroup.BINDER,
            labelSemantics = SuiSignalLabel.Fixed(SuiFixedLabel.DIRECT_BINDER),
            detailSemantics = SuiSignalDetail.AppendElapsed(
                SuiSignalDetail.Message(SuiDetailKind.SERVICE_DESCRIPTOR, listOf(SuiDetailArg.Raw("android.app.IActivityManager"))),
                37L,
            ),
        )
        val row = mapper.map(ready(listOf(semantic))).sections.single { it.group == SuiSignalGroup.BINDER }.rows.single()
        assertEquals(message(SuiCopyKey.LABEL_DIRECT_BINDER), row.label)
        assertEquals(message(SuiCopyKey.STATE_DETECTED), row.value)
        assertEquals(
            message(
                SuiCopyKey.DETAIL_ELAPSED_SUFFIX,
                TextArg.Nested(message(SuiCopyKey.DETAIL_SERVICE_DESCRIPTOR, TextArg.Literal("android.app.IActivityManager"))),
                TextArg.Count(37L),
            ),
            row.detail,
        )
        assertTrue(row.detailMonospace)

        val legacy = signal(label = "legacy label; %1\$s", detail = "_SUI transact=7 errno=13", group = SuiSignalGroup.BINDER)
        val legacyRow = mapper.map(ready(listOf(legacy))).sections.single { it.group == SuiSignalGroup.BINDER }.rows.single()
        assertEquals(UiText.Literal("legacy label; %1\$s"), legacyRow.label)
        assertEquals(UiText.Literal("_SUI transact=7 errno=13"), legacyRow.detail)
        assertTrue(legacyRow.detailMonospace)
    }

    @Test
    fun `coverage rows keep raw unavailable reason typed counts and report status`() {
        val reason = "isolated probe failed: errno=13; %1\$s"
        val report = ready(
            listOf(
                signal(group = SuiSignalGroup.BINDER, state = SuiSignalState.UNAVAILABLE),
                signal(group = SuiSignalGroup.FILES, state = SuiSignalState.DETECTED),
                signal(group = SuiSignalGroup.FILES, state = SuiSignalState.TIMING_ANOMALY),
                signal(group = SuiSignalGroup.PACKAGES, state = SuiSignalState.ARTIFACT),
                signal(group = SuiSignalGroup.PACKAGES, state = SuiSignalState.NOT_OBSERVED),
            ),
            unavailableReason = reason,
        )
        val rows = mapper.map(report).sections.single { it.group == SuiSignalGroup.COVERAGE }.rows
        assertEquals(
            SuiDetailRowCopy(
                label = message(SuiCopyKey.FACT_COVERAGE),
                value = message(SuiCopyKey.VALUE_PARTIAL),
                status = support,
                detail = UiText.Literal(reason),
            ),
            rows[0],
        )
        assertEquals(
            SuiDetailRowCopy(
                label = message(SuiCopyKey.ROW_SIGNALS),
                value = message(SuiCopyKey.VALUE_COUNT, TextArg.Count(3L)),
                status = danger,
            ),
            rows[1],
        )
        assertEquals(report.toDetectorStatus(), rows[1].status)
        assertNull(mapper.map(ready(listOf(signal(group = SuiSignalGroup.FILES)))).sections.last().rows[0].detail)
    }

    @Test
    fun `canonical english section titles stay stable for report exports`() {
        val expected = mapOf(
            SuiSignalGroup.BINDER to "Binder services",
            SuiSignalGroup.TIMING to "Binder timing",
            SuiSignalGroup.MOUNTS to "Mounts",
            SuiSignalGroup.FILES to "File artifacts",
            SuiSignalGroup.PROCESS to "Process traces",
            SuiSignalGroup.PACKAGES to "Packages",
            SuiSignalGroup.ENVIRONMENT to "Environment",
            SuiSignalGroup.DIAGNOSTICS to "Diagnostics",
            SuiSignalGroup.COVERAGE to "Detection coverage",
        )
        assertEquals(SuiSignalGroup.entries.toSet(), expected.keys)
        expected.forEach { (group, title) -> assertEquals(title, canonicalSectionTitle(group)) }
    }
}
