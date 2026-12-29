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

package com.eltavine.duckdetector.features.tee.presentation.copy

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeAnomalyCountCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCardCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceSectionCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceSectionKind as DomainSectionKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeUiCopyKeyTest {

    @Test
    fun `ui key wraps the domain key and keeps its resource name and plural kind`() {
        val textKey = TeeUiCopyKey(TeeCardCopyKey.CARD_TITLE)
        assertEquals("tee_copy_card_title", textKey.resourceName)
        assertFalse(textKey.isPlural)

        val overrideKey = TeeUiCopyKey(TeeCardCopyKey.ACTION_WITH_COUNTER)
        assertEquals("tee_footer_action_count", overrideKey.resourceName)
        assertFalse(overrideKey.isPlural)

        val pluralKey = TeeUiCopyKey(TeeAnomalyCountCopyKey.TAMPERED)
        assertEquals("tee_copy_tampered", pluralKey.resourceName)
        assertTrue(pluralKey.isPlural)
    }

    @Test
    fun `literal text crosses the boundary unchanged`() {
        val raw = "SHA-256: ab:cd / com.example.package"
        assertEquals(UiText.Literal(raw), DomainCopyText.Literal(raw).toUiText())
    }

    @Test
    fun `message conversion preserves key argument order and nested descriptors`() {
        val nested = DomainCopyText.Message<TeeCopyKey>(TeeCardCopyKey.NETWORK_LABEL)
        val descriptor = DomainCopyText.Message<TeeCopyKey>(
            TeeReportCopyKey.SUMMARY_CONSISTENT_WITH_INDICATOR,
            listOf(
                DomainCopyArg.Nested(nested),
                DomainCopyArg.Literal("raw-id"),
                DomainCopyArg.Count(42),
            ),
        )

        assertEquals(
            UiText.Message(
                TeeUiCopyKey(TeeReportCopyKey.SUMMARY_CONSISTENT_WITH_INDICATOR),
                listOf(
                    TextArg.Nested(UiText.Message(TeeUiCopyKey(TeeCardCopyKey.NETWORK_LABEL))),
                    TextArg.Literal("raw-id"),
                    TextArg.Count(42),
                ),
            ),
            descriptor.toUiText(),
        )
    }

    @Test
    fun `plural conversion preserves count and nested arguments`() {
        val descriptor = DomainCopyText.Plural<TeeCopyKey>(
            TeeAnomalyCountCopyKey.TAMPERED,
            count = 3,
            args = listOf(DomainCopyArg.Count(3), DomainCopyArg.Literal("raw")),
        )
        assertEquals(
            UiText.Plural(
                TeeUiCopyKey(TeeAnomalyCountCopyKey.TAMPERED),
                count = 3,
                args = listOf(TextArg.Count(3), TextArg.Literal("raw")),
            ),
            descriptor.toUiText(),
        )
    }

    @Test
    fun `every evidence section kind carries a distinct typed key`() {
        val kinds = DomainSectionKind.entries
        assertEquals(
            listOf(
                TeeEvidenceSectionCopyKey.TRUST,
                TeeEvidenceSectionCopyKey.ATTESTATION,
                TeeEvidenceSectionCopyKey.CHECKS,
            ),
            kinds.map { it.copyKey },
        )
        assertEquals(kinds.size, kinds.map { it.copyKey }.toSet().size)
        assertEquals(kinds.map { it.title }, listOf("Trust", "Attestation", "Checks"))
        kinds.forEach { kind ->
            val section = com.eltavine.duckdetector.features.tee.domain.TeeEvidenceSection(kind, emptyList())
            assertEquals(DomainCopyText.Message<TeeCopyKey>(kind.copyKey), section.titleCopy)
            assertEquals(kind.title, section.title)
        }
    }
}
