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
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoField
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoReport
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoStage
import com.eltavine.duckdetector.features.deviceinfo.presentation.copy.DeviceInfoCopyKey
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoCardCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceInfoCardCopyReachabilityTest {

    private val mapper = DeviceInfoCardCopyMapper()

    @Test
    fun `every declared Device Info copy key is emitted by at least one typed branch`() {
        val reports = listOf(
            DeviceInfoReport.loading(),
            DeviceInfoReport(DeviceInfoStage.READY, emptyList()),
            fullReadyReport(),
            DeviceInfoReport.failed("raw failure"),
            DeviceInfoReport(DeviceInfoStage.FAILED, emptyList()),
            DeviceInfoReport.collectionFailed(),
        )
        val emitted = mutableSetOf<DeviceInfoCopyKey>()
        reports.forEach { report ->
            collect(mapper.map(report), emitted)
        }

        assertEquals(DeviceInfoCopyKey.entries.toSet(), emitted)
        assertEquals(52, DeviceInfoCopyKey.entries.size)
    }

    @Test
    fun `all thirty typed fields have a distinct label key and Android header label is header only`() {
        val labelKeys = DeviceInfoCopyKey.entries.filter { it.name.startsWith("LABEL_") }.toSet()
        val fullCopy = mapper.map(fullReadyReport())
        val fieldLabels = fullCopy.sections.flatMap { it.rows }.mapNotNull { row ->
            (row.label as? UiText.Message)?.key
        }.toSet()
        val headerLabels = fullCopy.headerFacts.mapNotNull { fact ->
            (fact.label as? UiText.Message)?.key
        }.toSet()

        assertEquals(DeviceInfoField.entries.size, fieldLabels.size)
        assertEquals(31, labelKeys.size)
        assertEquals(labelKeys, fieldLabels + headerLabels)
        assertTrue(DeviceInfoCopyKey.LABEL_ANDROID in headerLabels)
        assertTrue(DeviceInfoCopyKey.LABEL_ANDROID !in fieldLabels)
    }

    private fun collect(copy: DeviceInfoCardCopy, into: MutableSet<DeviceInfoCopyKey>) {
        copy.title.collectKeys(into)
        copy.subtitle.collectKeys(into)
        copy.verdict.collectKeys(into)
        copy.summary.collectKeys(into)
        copy.headerFacts.forEach { fact ->
            fact.label.collectKeys(into)
            fact.value.collectKeys(into)
        }
        copy.sections.forEach { section ->
            section.title.collectKeys(into)
            section.rows.forEach { row ->
                row.label.collectKeys(into)
                row.value.collectKeys(into)
            }
        }
    }

    private fun UiText.collectKeys(into: MutableSet<DeviceInfoCopyKey>) {
        when (this) {
            is UiText.Literal -> Unit
            is UiText.Message -> {
                val declared = key
                if (declared is DeviceInfoCopyKey) into.add(declared)
            }
            is UiText.Plural -> {
                val declared = key
                if (declared is DeviceInfoCopyKey) into.add(declared)
            }
        }
    }
}
