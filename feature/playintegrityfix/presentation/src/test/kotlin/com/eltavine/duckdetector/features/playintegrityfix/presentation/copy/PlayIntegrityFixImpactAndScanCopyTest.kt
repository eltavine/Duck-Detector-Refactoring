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
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixImpactCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PlayIntegrityFixImpactAndScanCopyTest {

    @Test
    fun `loading and failed scan rows expose every label with matching placeholders`() {
        val expectedLabels = expectedScanLabels()
        val loading = loadingReport().cardCopy().scanRows
        assertEquals(expectedLabels, loading.map { it.label })
        loading.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_PENDING), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.SUPPORT))
            assertTrue(row.detail.isEmpty())
            assertFalse(row.detailMonospace)
        }

        val failed = failedReport().cardCopy().scanRows
        assertEquals(expectedLabels, failed.map { it.label })
        failed.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.ERROR))
            assertTrue(row.detail.isEmpty())
            assertFalse(row.detailMonospace)
        }
    }

    @Test
    fun `impact loading and failure keep literal errors or their fallback message`() {
        val loading = loadingReport().cardCopy().impactItems.single()
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.IMPACT_LOADING), loading.text)
        assertStatus(loading.status, DetectorStatus.info(InfoKind.SUPPORT))

        val raw = "native stderr: permission denied\npath=/proc/self/maps"
        val failed = failedReport(raw).cardCopy().impactItems.single()
        assertEquals(UiText.Literal(raw), failed.text)
        assertStatus(failed.status, DetectorStatus.info(InfoKind.ERROR))

        val fallback = failedReport(null).cardCopy().impactItems.single()
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.IMPACT_FAILED), fallback.text)
        assertStatus(fallback.status, DetectorStatus.info(InfoKind.ERROR))
    }

    @Test
    fun `all residue groups produce typed impacts followed by the caution`() {
        val impacts = readyReport(
            propertySignals = listOf(signal(severity = PlayIntegrityFixSignalSeverity.DANGER)),
            consistencySignals = listOf(signal(group = PlayIntegrityFixGroup.CONSISTENCY, severity = PlayIntegrityFixSignalSeverity.WARNING)),
            nativeSignals = listOf(
                signal(group = PlayIntegrityFixGroup.NATIVE, severity = PlayIntegrityFixSignalSeverity.WARNING),
                signal(group = PlayIntegrityFixGroup.NATIVE, severity = PlayIntegrityFixSignalSeverity.DANGER),
            ),
        ).cardCopy().impactItems
        assertEquals(
            listOf(
                PlayIntegrityFixCopyKey.IMPACT_PROPERTIES,
                PlayIntegrityFixCopyKey.IMPACT_CONSISTENCY,
                PlayIntegrityFixCopyKey.IMPACT_NATIVE,
                PlayIntegrityFixCopyKey.IMPACT_CAUTION,
            ),
            impacts.map { it.text.messageKey() },
        )
        assertStatus(impacts[0].status, DetectorStatus.danger())
        assertStatus(impacts[1].status, DetectorStatus.warning())
        assertStatus(impacts[2].status, DetectorStatus.danger())
        assertStatus(impacts[3].status, DetectorStatus.info(InfoKind.SUPPORT))
    }

    @Test
    fun `warning-only residue groups lower the property and native impact severity`() {
        val properties = readyReport(
            propertySignals = listOf(signal(severity = PlayIntegrityFixSignalSeverity.WARNING)),
        ).cardCopy().impactItems
        assertEquals(
            listOf(PlayIntegrityFixCopyKey.IMPACT_PROPERTIES, PlayIntegrityFixCopyKey.IMPACT_CAUTION),
            properties.map { it.text.messageKey() },
        )
        assertStatus(properties[0].status, DetectorStatus.warning())

        val native = readyReport(
            nativeSignals = listOf(signal(group = PlayIntegrityFixGroup.NATIVE, severity = PlayIntegrityFixSignalSeverity.WARNING)),
        ).cardCopy().impactItems
        assertEquals(
            listOf(PlayIntegrityFixCopyKey.IMPACT_NATIVE, PlayIntegrityFixCopyKey.IMPACT_CAUTION),
            native.map { it.text.messageKey() },
        )
        assertStatus(native[0].status, DetectorStatus.warning())
    }

    @Test
    fun `empty ready reports distinguish clean coverage from unavailable native probes`() {
        val clean = readyReport(nativeAvailable = true).cardCopy().impactItems
        assertEquals(
            listOf(PlayIntegrityFixCopyKey.IMPACT_CLEAN, PlayIntegrityFixCopyKey.IMPACT_CAUTION),
            clean.map { it.text.messageKey() },
        )
        assertStatus(clean[0].status, DetectorStatus.allClear())
        assertStatus(clean[1].status, DetectorStatus.info(InfoKind.SUPPORT))

        val unavailable = readyReport(nativeAvailable = false).cardCopy().impactItems
        assertEquals(listOf(PlayIntegrityFixCopyKey.IMPACT_NATIVE_UNAVAILABLE), unavailable.map { it.text.messageKey() })
        assertStatus(unavailable.single().status, DetectorStatus.info(InfoKind.SUPPORT))
    }

    @Test
    fun `reduced native coverage replaces clean and caution but keeps residue impacts`() {
        val impacts = readyReport(
            nativeAvailable = false,
            propertySignals = listOf(signal(severity = PlayIntegrityFixSignalSeverity.WARNING)),
            consistencySignals = listOf(signal(group = PlayIntegrityFixGroup.CONSISTENCY, severity = PlayIntegrityFixSignalSeverity.WARNING)),
            nativeSignals = listOf(signal(group = PlayIntegrityFixGroup.NATIVE, severity = PlayIntegrityFixSignalSeverity.WARNING)),
        ).cardCopy().impactItems
        assertEquals(
            listOf(
                PlayIntegrityFixCopyKey.IMPACT_PROPERTIES,
                PlayIntegrityFixCopyKey.IMPACT_CONSISTENCY,
                PlayIntegrityFixCopyKey.IMPACT_NATIVE,
                PlayIntegrityFixCopyKey.IMPACT_NATIVE_UNAVAILABLE,
            ),
            impacts.map { it.text.messageKey() },
        )
        impacts.take(3).forEach { assertStatus(it.status, DetectorStatus.warning()) }
        assertStatus(impacts.last().status, DetectorStatus.info(InfoKind.SUPPORT))
    }

    @Test
    fun `ready scan rows render all counts as literals and map each status branch`() {
        val report = readyReport(
            checkedPropertyCount = 42,
            propertySignals = listOf(
                signal(severity = PlayIntegrityFixSignalSeverity.DANGER),
                signal(severity = PlayIntegrityFixSignalSeverity.WARNING),
            ),
            reflectionHitCount = 3,
            getpropHitCount = 0,
            jvmHitCount = 1,
            nativePropertyHitCount = 2,
            nativeTraceCount = 4,
            nativeSignals = listOf(signal(group = PlayIntegrityFixGroup.NATIVE, severity = PlayIntegrityFixSignalSeverity.DANGER)),
            nativeAvailable = true,
        )
        val rows = report.cardCopy().scanRows
        assertEquals(expectedScanLabels(), rows.map { it.label })
        assertEquals(listOf("42", "2", "3", "0", "1", "2", "4").map { UiText.Literal(it) }, rows.take(7).map { it.value })
        assertStatus(rows[0].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertStatus(rows[1].status, DetectorStatus.danger())
        assertStatus(rows[2].status, DetectorStatus.allClear())
        assertStatus(rows[3].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertStatus(rows[4].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertStatus(rows[5].status, DetectorStatus.warning())
        assertStatus(rows[6].status, DetectorStatus.danger())
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_LOADED), rows[7].value)
        assertStatus(rows[7].status, DetectorStatus.allClear())
        rows.forEach { row ->
            assertTrue(row.detail.isEmpty())
            assertFalse(row.detailMonospace)
        }
    }

    @Test
    fun `clean scan statuses reset when counts are zero and library is available`() {
        val rows = readyReport(nativeAvailable = true).cardCopy().scanRows
        assertEquals(List(7) { UiText.Literal("0") }, rows.take(7).map { it.value })
        listOf(0, 1, 2, 3, 4, 5, 6).forEach { index ->
            val expected = if (index in setOf(1, 5, 6)) DetectorStatus.allClear() else DetectorStatus.info(InfoKind.SUPPORT)
            assertStatus(rows[index].status, expected)
        }
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_LOADED), rows[7].value)
        assertStatus(rows[7].status, DetectorStatus.allClear())
    }

    @Test
    fun `warning signal status and unavailable native counts remain distinguishable`() {
        val propertyWarning = readyReport(
            propertySignals = listOf(signal(severity = PlayIntegrityFixSignalSeverity.WARNING)),
        ).cardCopy().scanRows
        assertStatus(propertyWarning[1].status, DetectorStatus.warning())

        val unavailable = readyReport(
            nativePropertyHitCount = 1,
            nativeTraceCount = 1,
            nativeAvailable = false,
        ).cardCopy().scanRows
        assertStatus(unavailable[1].status, DetectorStatus.allClear())
        assertStatus(unavailable[5].status, DetectorStatus.warning())
        assertStatus(unavailable[6].status, DetectorStatus.warning())
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE), unavailable[7].value)
        assertStatus(unavailable[7].status, DetectorStatus.info(InfoKind.SUPPORT))

        val zeroUnavailable = readyReport(nativeAvailable = false).cardCopy().scanRows
        assertStatus(zeroUnavailable[5].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertStatus(zeroUnavailable[6].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE), zeroUnavailable[7].value)

        val dangerWithoutTraceCount = readyReport(
            nativeSignals = listOf(signal(group = PlayIntegrityFixGroup.NATIVE, severity = PlayIntegrityFixSignalSeverity.DANGER)),
        ).cardCopy().scanRows
        assertEquals(UiText.Literal("0"), dangerWithoutTraceCount[6].value)
        assertStatus(dangerWithoutTraceCount[6].status, DetectorStatus.danger())
    }

    private fun expectedScanLabels(): List<UiText> {
        return listOf(
            PlayIntegrityFixCopyKey.ROW_PROPERTIES_CHECKED,
            PlayIntegrityFixCopyKey.ROW_PROPERTY_HITS,
            PlayIntegrityFixCopyKey.ROW_REFLECTION_HITS,
            PlayIntegrityFixCopyKey.ROW_GETPROP_HITS,
            PlayIntegrityFixCopyKey.ROW_JVM_HITS,
            PlayIntegrityFixCopyKey.ROW_NATIVE_PROP_HITS,
            PlayIntegrityFixCopyKey.ROW_NATIVE_TRACES,
            PlayIntegrityFixCopyKey.ROW_NATIVE_LIBRARY,
        ).map { UiText.Message(it) }
    }
}
