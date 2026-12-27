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
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixMethodKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixMethodOutcome
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PlayIntegrityFixMethodCopyMapperTest {

    @Test
    fun `loading exposes seven pending method rows in enum order`() {
        val rows = loadingReport().cardCopy().methodRows
        assertEquals(expectedLabels(), rows.map { it.label.messageKey() })
        rows.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_PENDING), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.SUPPORT))
            assertTrue(row.detail.isEmpty())
            assertTrue(row.detailMonospace)
        }
    }

    @Test
    fun `failed exposes seven failed method rows without a detail payload`() {
        val rows = failedReport().cardCopy().methodRows
        assertEquals(expectedLabels(), rows.map { it.label.messageKey() })
        rows.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_FAILED), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.ERROR))
            assertTrue(row.detail.isEmpty())
            assertTrue(row.detailMonospace)
        }
    }

    @Test
    fun `ready method rows localize labels and details and map every outcome status`() {
        val outcomes = listOf(
            PlayIntegrityFixMethodOutcome.CLEAN,
            PlayIntegrityFixMethodOutcome.DETECTED,
            PlayIntegrityFixMethodOutcome.WARNING,
            PlayIntegrityFixMethodOutcome.SUPPORT,
        )
        val report = readyReport(
            methods = PlayIntegrityFixMethodKind.entries.mapIndexed { index, kind ->
                method(kind = kind, outcome = outcomes[index % outcomes.size], label = "legacy label $index", detail = "legacy detail $index")
            },
        )
        val rows = report.cardCopy().methodRows

        assertEquals(7, rows.size)
        rows.forEachIndexed { index, row ->
            val kind = PlayIntegrityFixMethodKind.entries[index]
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.valueOf("METHOD_${kind.name}")), row.label)
            assertEquals(
                listOf(UiText.Message(PlayIntegrityFixCopyKey.valueOf("DETAIL_METHOD_${kind.name}"))),
                row.detail,
            )
            assertTrue(row.detailMonospace)
            assertStatus(row.status, expectedOutcomeStatus(outcomes[index % outcomes.size]))
        }
    }

    @Test
    fun `method without a typed kind keeps canonical label summary and detail literally`() {
        val report = readyReport(
            methods = listOf(
                method(
                    kind = null,
                    outcome = PlayIntegrityFixMethodOutcome.WARNING,
                    label = "Custom probe — 原样标签",
                    summary = "raw summary -> not parsed",
                    detail = "path=/data/local/tmp/libfoo.so\nhash=abc",
                ),
            ),
        )
        val row = report.cardCopy().methodRows.single()
        assertEquals(UiText.Literal("Custom probe — 原样标签"), row.label)
        assertEquals(UiText.Literal("raw summary -> not parsed"), row.value)
        assertEquals(listOf(UiText.Literal("path=/data/local/tmp/libfoo.so\nhash=abc")), row.detail)
        assertStatus(row.status, DetectorStatus.warning())
        assertTrue(row.detailMonospace)
    }

    @Test
    fun `reflection and getprop hit counts use the hits plural and zero is unavailable`() {
        assertEquals(plural(PlayIntegrityFixCopyKey.METHOD_SUMMARY_HITS, 1), summary(PlayIntegrityFixMethodKind.REFLECTION_API, readyReport(reflectionHitCount = 1)))
        assertEquals(plural(PlayIntegrityFixCopyKey.METHOD_SUMMARY_HITS, 4), summary(PlayIntegrityFixMethodKind.REFLECTION_API, readyReport(reflectionHitCount = 4)))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE), summary(PlayIntegrityFixMethodKind.REFLECTION_API, readyReport()))
        assertEquals(plural(PlayIntegrityFixCopyKey.METHOD_SUMMARY_HITS, 2), summary(PlayIntegrityFixMethodKind.GETPROP_SNAPSHOT, readyReport(getpropHitCount = 2)))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE), summary(PlayIntegrityFixMethodKind.GETPROP_SNAPSHOT, readyReport(getpropHitCount = -1)))
    }

    @Test
    fun `jvm fallback count uses its own plural and zero means not needed`() {
        assertEquals(plural(PlayIntegrityFixCopyKey.METHOD_SUMMARY_FALLBACKS, 3), summary(PlayIntegrityFixMethodKind.JVM_FALLBACK, readyReport(jvmHitCount = 3)))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_NOT_NEEDED), summary(PlayIntegrityFixMethodKind.JVM_FALLBACK, readyReport()))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_NOT_NEEDED), summary(PlayIntegrityFixMethodKind.JVM_FALLBACK, readyReport(nativeAvailable = false)))
    }

    @Test
    fun `native libc props report hits clean or unavailable from typed counts`() {
        assertEquals(plural(PlayIntegrityFixCopyKey.METHOD_SUMMARY_HITS, 2), summary(PlayIntegrityFixMethodKind.NATIVE_LIBC_PROPS, readyReport(nativePropertyHitCount = 2, nativeAvailable = false)))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_CLEAN), summary(PlayIntegrityFixMethodKind.NATIVE_LIBC_PROPS, readyReport(nativeAvailable = true)))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE), summary(PlayIntegrityFixMethodKind.NATIVE_LIBC_PROPS, readyReport(nativeAvailable = false)))
    }

    @Test
    fun `native maps report trace plural clean or unavailable from typed counts`() {
        assertEquals(plural(PlayIntegrityFixCopyKey.METHOD_SUMMARY_TRACES, 5), summary(PlayIntegrityFixMethodKind.NATIVE_MAPS, readyReport(nativeTraceCount = 5, nativeAvailable = false)))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_CLEAN), summary(PlayIntegrityFixMethodKind.NATIVE_MAPS, readyReport(nativeAvailable = true)))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE), summary(PlayIntegrityFixMethodKind.NATIVE_MAPS, readyReport(nativeAvailable = false)))
    }

    @Test
    fun `property catalog uses property signal size not the legacy summary`() {
        val report = readyReport(propertySignals = listOf(signal(), signal(severity = com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity.WARNING)), nativeAvailable = false)
        assertEquals(plural(PlayIntegrityFixCopyKey.METHOD_SUMMARY_HITS, 2), summary(PlayIntegrityFixMethodKind.PROPERTY_CATALOG, report))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_CLEAN), summary(PlayIntegrityFixMethodKind.PROPERTY_CATALOG, readyReport(nativeAvailable = false)))
    }

    @Test
    fun `source consistency distinguishes mismatches aligned and partial coverage`() {
        val mismatches = readyReport(consistencySignals = listOf(signal(), signal(), signal()))
        assertEquals(plural(PlayIntegrityFixCopyKey.METHOD_SUMMARY_MISMATCHES, 3), summary(PlayIntegrityFixMethodKind.SOURCE_CONSISTENCY, mismatches))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_ALIGNED), summary(PlayIntegrityFixMethodKind.SOURCE_CONSISTENCY, readyReport(nativeAvailable = true)))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_PARTIAL), summary(PlayIntegrityFixMethodKind.SOURCE_CONSISTENCY, readyReport(nativeAvailable = false)))
    }

    private fun summary(kind: PlayIntegrityFixMethodKind, report: PlayIntegrityFixReport): UiText {
        return report.copy(methods = listOf(method(kind = kind)))
            .cardCopy()
            .methodRows
            .single()
            .value
    }

    private fun plural(key: PlayIntegrityFixCopyKey, count: Int): UiText.Plural {
        return UiText.Plural(key, count.toLong(), listOf(TextArg.Count(count.toLong())))
    }

    private fun expectedLabels(): List<PlayIntegrityFixCopyKey> {
        return PlayIntegrityFixMethodKind.entries.map { PlayIntegrityFixCopyKey.valueOf("METHOD_${it.name}") }
    }

    private fun expectedOutcomeStatus(outcome: PlayIntegrityFixMethodOutcome): DetectorStatus {
        return when (outcome) {
            PlayIntegrityFixMethodOutcome.CLEAN -> DetectorStatus.allClear()
            PlayIntegrityFixMethodOutcome.DETECTED -> DetectorStatus.danger()
            PlayIntegrityFixMethodOutcome.WARNING -> DetectorStatus.warning()
            PlayIntegrityFixMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
        }
    }
}
