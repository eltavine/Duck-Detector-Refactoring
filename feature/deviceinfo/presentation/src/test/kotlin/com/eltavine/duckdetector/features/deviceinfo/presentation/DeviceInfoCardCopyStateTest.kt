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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoEntry
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoFailureKind
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoReport
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSection
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSectionKind
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoStage
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoValueAvailability
import com.eltavine.duckdetector.features.deviceinfo.presentation.copy.DeviceInfoCopyKey
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceInfoCardCopyStateTest {

    private val mapper = DeviceInfoCardCopyMapper()

    @Test
    fun `loading report uses typed pending headline facts and placeholder sections`() {
        val copy = mapper.map(DeviceInfoReport.loading())

        assertEquals(message(DeviceInfoCopyKey.TITLE), copy.title)
        assertEquals(message(DeviceInfoCopyKey.SUBTITLE_LOADING), copy.subtitle)
        assertEquals(message(DeviceInfoCopyKey.VERDICT_LOADING), copy.verdict)
        assertEquals(message(DeviceInfoCopyKey.SUMMARY_LOADING), copy.summary)
        assertEquals(
            listOf(
                DeviceInfoHeaderFact.BRAND,
                DeviceInfoHeaderFact.MODEL,
                DeviceInfoHeaderFact.ANDROID,
                DeviceInfoHeaderFact.SDK,
            ),
            copy.headerFacts.map { it.fact },
        )
        assertEquals(
            listOf(
                message(DeviceInfoCopyKey.LABEL_BRAND),
                message(DeviceInfoCopyKey.LABEL_MODEL),
                message(DeviceInfoCopyKey.LABEL_ANDROID),
                message(DeviceInfoCopyKey.LABEL_SDK),
            ),
            copy.headerFacts.map { it.label },
        )
        copy.headerFacts.forEach { fact ->
            assertEquals(message(DeviceInfoCopyKey.PLACEHOLDER_PENDING), fact.value)
        }
        assertEquals(DeviceInfoSectionKind.entries, copy.sections.map { it.kind })
        assertEquals(
            DeviceInfoSectionKind.entries.map(::sectionTitle),
            copy.sections.map { it.title },
        )
        copy.sections.forEach { section ->
            assertEquals(1, section.rows.size)
            val row = section.rows.single()
            assertEquals(message(DeviceInfoCopyKey.LOADING_LABEL), row.label)
            assertEquals(message(DeviceInfoCopyKey.PLACEHOLDER_PENDING), row.value)
            assertEquals(false, row.detailMonospace)
        }
    }

    @Test
    fun `failed report keeps a raw error message literal in both summary and reason row`() {
        val raw = "Device info collection failed. 原始错误: closed"
        val copy = mapper.map(DeviceInfoReport.failed(raw))

        assertEquals(message(DeviceInfoCopyKey.SUBTITLE_FAILED), copy.subtitle)
        assertEquals(message(DeviceInfoCopyKey.VERDICT_FAILED), copy.verdict)
        assertEquals(UiText.Literal(raw), copy.summary)
        copy.headerFacts.forEach { fact ->
            assertEquals(message(DeviceInfoCopyKey.PLACEHOLDER_ERROR), fact.value)
        }
        val section = copy.sections.single()
        assertEquals(null, section.kind)
        assertEquals(message(DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE), section.title)
        val row = section.rows.single()
        assertEquals(message(DeviceInfoCopyKey.ERROR_REASON_LABEL), row.label)
        assertEquals(UiText.Literal(raw), row.value)
        assertEquals(false, row.detailMonospace)
    }

    @Test
    fun `default failed report without message distinguishes unknown reason from collection failure`() {
        val legacy = DeviceInfoReport(stage = DeviceInfoStage.FAILED, sections = emptyList())

        assertEquals(DeviceInfoFailureKind.MESSAGE, legacy.failureKind)
        val copy = mapper.map(legacy)
        assertEquals(message(DeviceInfoCopyKey.ERROR_COLLECTION_FAILED), copy.summary)
        assertEquals(
            message(DeviceInfoCopyKey.ERROR_UNKNOWN),
            copy.sections.single().rows.single().value,
        )
    }

    @Test
    fun `collection failure flag uses the fixed collection failure copy in both places`() {
        val report = DeviceInfoReport.collectionFailed()

        assertEquals(DeviceInfoStage.FAILED, report.stage)
        assertEquals(DeviceInfoFailureKind.COLLECTION_FAILED, report.failureKind)
        assertEquals("Device info collection failed.", report.errorMessage)
        val copy = mapper.map(report)
        assertEquals(message(DeviceInfoCopyKey.ERROR_COLLECTION_FAILED), copy.summary)
        assertEquals(
            message(DeviceInfoCopyKey.ERROR_COLLECTION_FAILED),
            copy.sections.single().rows.single().value,
        )
        copy.headerFacts.forEach { fact ->
            assertEquals(message(DeviceInfoCopyKey.PLACEHOLDER_ERROR), fact.value)
        }
    }

    @Test
    fun `raw error text matching fixed copy is still kept as literal evidence`() {
        val raw = "Device info collection failed."
        val copy = mapper.map(DeviceInfoReport.failed(raw))

        assertEquals(UiText.Literal(raw), copy.summary)
        assertEquals(UiText.Literal(raw), copy.sections.single().rows.single().value)
    }

    @Test
    fun `ready subtitle is a plural that carries typed total count`() {
        val empty = mapper.map(DeviceInfoReport(DeviceInfoStage.READY, emptyList()))
        assertEquals(
            UiText.Plural(
                key = DeviceInfoCopyKey.SUBTITLE_READY,
                count = 0,
                args = listOf(TextArg.Count(0)),
            ),
            empty.subtitle,
        )
        assertEquals(message(DeviceInfoCopyKey.VERDICT_READY), empty.verdict)
        assertEquals(message(DeviceInfoCopyKey.SUMMARY_READY), empty.summary)
        assertEquals(emptyList<Any>(), empty.sections)
        empty.headerFacts.forEach { fact ->
            assertEquals(message(DeviceInfoCopyKey.PLACEHOLDER_UNAVAILABLE), fact.value)
        }

        val one = mapper.map(
            DeviceInfoReport(
                DeviceInfoStage.READY,
                listOf(DeviceInfoSection(DeviceInfoSectionKind.CONTEXT, listOf(DeviceInfoEntry("Kernel", "6.1"))))
            )
        )
        assertEquals(1L, one.subtitle.let { it as UiText.Plural }.count)
        assertEquals(listOf(TextArg.Count(1)), (one.subtitle as UiText.Plural).args)

        val two = mapper.map(fullReadyReport())
        val plural = two.subtitle as UiText.Plural
        assertEquals(DeviceInfoCopyKey.SUBTITLE_READY, plural.key)
        assertEquals(30L, plural.count)
        assertEquals(listOf(TextArg.Count(30)), plural.args)
    }

    @Test
    fun `legacy entry and failed factory defaults remain compatible`() {
        val entry = DeviceInfoEntry("Brand", "Google")
        assertEquals(null, entry.field)
        assertEquals(null, entry.key)
        assertEquals(DeviceInfoValueAvailability.AVAILABLE, entry.availability)

        val failed = DeviceInfoReport.failed("raw")
        assertEquals(DeviceInfoFailureKind.MESSAGE, failed.failureKind)
        assertEquals(DeviceInfoReport(DeviceInfoStage.FAILED, emptyList(), "raw"), failed)
    }

    private fun message(key: DeviceInfoCopyKey): UiText = UiText.Message(key)

    private fun sectionTitle(kind: DeviceInfoSectionKind): UiText {
        val key = when (kind) {
            DeviceInfoSectionKind.IDENTITY -> DeviceInfoCopyKey.SECTION_IDENTITY
            DeviceInfoSectionKind.BUILD -> DeviceInfoCopyKey.SECTION_BUILD
            DeviceInfoSectionKind.ANDROID -> DeviceInfoCopyKey.SECTION_ANDROID
            DeviceInfoSectionKind.RUNTIME -> DeviceInfoCopyKey.SECTION_RUNTIME
            DeviceInfoSectionKind.CONTEXT -> DeviceInfoCopyKey.SECTION_CONTEXT
        }
        return message(key)
    }
}
