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
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixGroup
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalLabel
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixValueKind
import com.eltavine.duckdetector.features.playintegrityfix.presentation.PlayIntegrityFixCardModelMapper
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixCardCopy
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PlayIntegrityFixHeadlineCopyTest {

    @Test
    fun `loading copy exposes pending values and every section title`() {
        val model = PlayIntegrityFixCardModelMapper().map(loadingReport())
        val copy = model.copy

        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.TITLE), copy.title)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SUBTITLE_LOADING), copy.subtitle)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VERDICT_LOADING), copy.verdict)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_LOADING), copy.summary)
        assertSectionTitles(copy)
        model.headerFacts.forEach { fact ->
            assertStatus(fact.status, DetectorStatus.info(InfoKind.SUPPORT))
        }
    }

    @Test
    fun `failed copy preserves the raw error and falls back when no detail exists`() {
        val message = "native bridge threw IllegalStateException at /data/local/tmp/raw\nline 2"
        val failedModel = PlayIntegrityFixCardModelMapper().map(failedReport(message))
        val withMessage = failedModel.copy

        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SUBTITLE_FAILED), withMessage.subtitle)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VERDICT_FAILED), withMessage.verdict)
        assertEquals(UiText.Literal(message), withMessage.summary)
        assertEquals(UiText.Literal(message), withMessage.impactItems.single().text)
        assertStatus(withMessage.impactItems.single().status, DetectorStatus.info(InfoKind.ERROR))
        assertFailurePlaceholders(withMessage)
        failedModel.headerFacts.forEach { fact ->
            assertStatus(fact.status, DetectorStatus.info(InfoKind.ERROR))
        }

        val withoutMessage = failedReport(null).cardCopy()
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_FAILED), withoutMessage.summary)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_FAILED).key, withoutMessage.summary.messageKey())
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.IMPACT_FAILED), withoutMessage.impactItems.single().text)
    }

    @Test
    fun `ready danger report uses counts plural verdict and typed native total`() {
        val report = readyReport(
            propertySignals = listOf(
                signal(id = "p1", group = PlayIntegrityFixGroup.PROPERTIES, severity = PlayIntegrityFixSignalSeverity.DANGER),
                signal(id = "p2", group = PlayIntegrityFixGroup.PROPERTIES, severity = PlayIntegrityFixSignalSeverity.WARNING),
            ),
            consistencySignals = listOf(
                signal(id = "c1", group = PlayIntegrityFixGroup.CONSISTENCY, severity = PlayIntegrityFixSignalSeverity.WARNING),
            ),
            nativeSignals = listOf(
                signal(id = "n1", group = PlayIntegrityFixGroup.NATIVE, severity = PlayIntegrityFixSignalSeverity.DANGER),
                signal(id = "n2", group = PlayIntegrityFixGroup.NATIVE, severity = PlayIntegrityFixSignalSeverity.WARNING),
            ),
            checkedPropertyCount = 7,
            nativePropertyHitCount = 1,
            nativeTraceCount = 3,
        )
        val model = PlayIntegrityFixCardModelMapper().map(report)
        val copy = model.copy

        assertEquals(
            UiText.Message(
                PlayIntegrityFixCopyKey.SUBTITLE_READY,
                listOf(TextArg.Count(7), TextArg.Count(2), TextArg.Count(1), TextArg.Count(3)),
            ),
            copy.subtitle,
        )
        assertEquals(
            UiText.Plural(PlayIntegrityFixCopyKey.VERDICT_DANGER, 2, listOf(TextArg.Count(2))),
            copy.verdict,
        )
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_DANGER), copy.summary)

        val facts = copy.headerFacts
        assertEquals(PlayIntegrityFixHeaderFact.entries, facts.map { it.fact })
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.FACT_DIRECT), facts[0].label)
        assertEquals(UiText.Literal("2"), facts[0].value)
        assertStatus(model.headerFacts[0].status, DetectorStatus.danger())
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.FACT_REVIEW), facts[1].label)
        assertEquals(UiText.Literal("3"), facts[1].value)
        assertStatus(model.headerFacts[1].status, DetectorStatus.warning())
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.FACT_PROPS), facts[2].label)
        assertEquals(UiText.Literal("2"), facts[2].value)
        assertStatus(model.headerFacts[2].status, DetectorStatus.danger())
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.FACT_NATIVE), facts[3].label)
        assertEquals(UiText.Literal("4"), facts[3].value)
        assertStatus(model.headerFacts[3].status, DetectorStatus.danger())
    }

    @Test
    fun `warning only report pluralizes review signals one at a time`() {
        val report = readyReport(
            propertySignals = listOf(signal(severity = PlayIntegrityFixSignalSeverity.WARNING)),
            checkedPropertyCount = 5,
            nativeTraceCount = 2,
        )
        val model = PlayIntegrityFixCardModelMapper().map(report)
        val copy = model.copy

        assertEquals(
            UiText.Plural(PlayIntegrityFixCopyKey.VERDICT_REVIEW, 1, listOf(TextArg.Count(1))),
            copy.verdict,
        )
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_WARNING), copy.summary)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_NONE), copy.headerFacts[0].value)
        assertStatus(model.headerFacts[0].status, DetectorStatus.allClear())
        assertEquals(UiText.Literal("1"), copy.headerFacts[1].value)
        assertStatus(model.headerFacts[1].status, DetectorStatus.warning())
        assertEquals(UiText.Literal("1"), copy.headerFacts[2].value)
        assertStatus(model.headerFacts[2].status, DetectorStatus.warning())
        assertEquals(UiText.Literal("2"), copy.headerFacts[3].value)
        assertStatus(model.headerFacts[3].status, DetectorStatus.allClear())
    }

    @Test
    fun `clean report prefers clean verdict over native unavailable verdict`() {
        val model = PlayIntegrityFixCardModelMapper().map(readyReport(checkedPropertyCount = 9))
        val copy = model.copy

        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VERDICT_CLEAN), copy.verdict)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_CLEAN), copy.summary)
        model.headerFacts.forEach { fact ->
            val copyFact = copy.headerFacts.first { it.fact == fact.fact }
            val expected = if (
                fact.fact == PlayIntegrityFixHeaderFact.PROPS ||
                fact.fact == PlayIntegrityFixHeaderFact.NATIVE
            ) {
                PlayIntegrityFixCopyKey.VALUE_CLEAN
            } else {
                PlayIntegrityFixCopyKey.VALUE_NONE
            }
            assertEquals(UiText.Message(expected), copyFact.value)
            assertStatus(fact.status, DetectorStatus.allClear())
        }
        assertTrue(copy.propertyRows.isEmpty())
        assertTrue(copy.consistencyRows.isEmpty())
        assertTrue(copy.nativeRows.isEmpty())
    }

    @Test
    fun `reduced native coverage surfaces support status without inventing residue`() {
        val model = PlayIntegrityFixCardModelMapper().map(readyReport(nativeAvailable = false))
        val copy = model.copy

        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VERDICT_NATIVE_REDUCED), copy.verdict)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_NATIVE_UNAVAILABLE), copy.summary)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_NONE), copy.headerFacts[0].value)
        assertStatus(model.headerFacts[0].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_NONE), copy.headerFacts[1].value)
        assertStatus(model.headerFacts[1].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_CLEAN), copy.headerFacts[2].value)
        assertStatus(model.headerFacts[2].status, DetectorStatus.allClear())
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_NA), copy.headerFacts[3].value)
        assertStatus(model.headerFacts[3].status, DetectorStatus.info(InfoKind.SUPPORT))
        assertEquals(2, copy.nativeRows.size)
        copy.nativeRows.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.SUPPORT))
            assertTrue(row.detailMonospace)
        }
    }

    @Test
    fun `native fact status distinguishes hit counts from warning signals`() {
        val countModel = PlayIntegrityFixCardModelMapper().map(readyReport(nativePropertyHitCount = 2))
        assertEquals(UiText.Literal("2"), countModel.copy.headerFacts[3].value)
        assertStatus(countModel.headerFacts[3].status, DetectorStatus.warning())

        val signalModel = PlayIntegrityFixCardModelMapper().map(
            readyReport(
                nativeSignals = listOf(
                    signal(group = PlayIntegrityFixGroup.NATIVE, severity = PlayIntegrityFixSignalSeverity.WARNING),
                ),
            ),
        )
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_CLEAN), signalModel.copy.headerFacts[3].value)
        assertStatus(signalModel.headerFacts[3].status, DetectorStatus.warning())

        val unavailableModel = PlayIntegrityFixCardModelMapper().map(
            readyReport(
                nativeAvailable = false,
                nativeTraceCount = 4,
                nativeSignals = listOf(
                    signal(group = PlayIntegrityFixGroup.NATIVE, severity = PlayIntegrityFixSignalSeverity.WARNING),
                ),
            ),
        )
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_NA), unavailableModel.copy.headerFacts[3].value)
        assertStatus(unavailableModel.headerFacts[3].status, DetectorStatus.warning())
    }

    @Test
    fun `card model mapper exposes copy and keeps canonical export fields`() {
        val report = readyReport(
            propertySignals = listOf(
                signal(
                    labelKind = PlayIntegrityFixSignalLabel.GMS_SPOOF,
                    valueKind = PlayIntegrityFixValueKind.DANGER,
                    value = "Danger",
                ),
            ),
            checkedPropertyCount = 7,
            nativeTraceCount = 3,
        )
        val model = PlayIntegrityFixCardModelMapper().map(report)

        assertEquals("Play Integrity Fix", model.title)
        assertEquals("7 props · 1 hits · 0 mismatch · 3 traces", model.subtitle)
        assertEquals("1 high-confidence residue signal(s)", model.verdict)
        assertEquals(
            "Direct spoof properties or runtime traces suggest active or recently used Play Integrity bypass infrastructure.",
            model.summary,
        )
        assertEquals(report.cardCopy(), model.copy)
        assertEquals("Danger", model.propertyRows.single().value)
        assertEquals(
            UiText.Message(PlayIntegrityFixCopyKey.VALUE_DANGER),
            model.copy.propertyRows.single().value,
        )
    }

    private fun assertSectionTitles(copy: PlayIntegrityFixCardCopy) {
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SECTION_SPOOF_PROPERTIES), copy.spoofPropertiesSectionTitle)
        assertEquals(
            UiText.Message(PlayIntegrityFixCopyKey.SECTION_CROSS_SOURCE_CONSISTENCY),
            copy.consistencySectionTitle,
        )
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SECTION_RUNTIME_TRACES), copy.runtimeTracesSectionTitle)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SECTION_IMPACT), copy.impactSectionTitle)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SECTION_DETECTION_METHODS), copy.methodSectionTitle)
        assertEquals(UiText.Message(PlayIntegrityFixCopyKey.SECTION_SCAN_SUMMARY), copy.scanSummarySectionTitle)
    }

    private fun assertFailurePlaceholders(copy: PlayIntegrityFixCardCopy) {
        assertEquals(
            listOf(
                PlayIntegrityFixHeaderFact.DIRECT,
                PlayIntegrityFixHeaderFact.REVIEW,
                PlayIntegrityFixHeaderFact.PROPS,
                PlayIntegrityFixHeaderFact.NATIVE,
            ),
            copy.headerFacts.map { it.fact },
        )
        copy.headerFacts.forEach { fact ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR), fact.value)
        }
        copy.propertyRows.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.ERROR))
        }
        copy.consistencyRows.single().let { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR), row.value)
            assertTrue(row.detailMonospace)
        }
        copy.nativeRows.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR), row.value)
            assertTrue(row.detailMonospace)
        }
        copy.methodRows.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_FAILED), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.ERROR))
        }
        copy.scanRows.forEach { row ->
            assertEquals(UiText.Message(PlayIntegrityFixCopyKey.VALUE_ERROR), row.value)
            assertStatus(row.status, DetectorStatus.info(InfoKind.ERROR))
        }
    }
}
