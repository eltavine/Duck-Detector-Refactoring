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

package com.eltavine.duckdetector.features.tee.presentation

import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceSection
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceSectionKind
import com.eltavine.duckdetector.features.tee.domain.TeeGrantEvidence
import com.eltavine.duckdetector.features.tee.domain.TeeGrantProbe
import com.eltavine.duckdetector.features.tee.domain.TeeReport
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeFindingCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeHeaderValueCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.TeeUiCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.toUiText
import org.junit.Assert.assertEquals
import org.junit.Test

class TeeCardCopyReachabilityTest {

    private val mapper = TeeCardModelMapper()

    @Test
    fun `every header value key is reachable from verdict tier and trust enums`() {
        val reached = mutableSetOf<TeeCopyKey>()
        fun collect(report: TeeReport) {
            mapper.map(report, isExpanded = false).headerFacts.forEach { fact ->
                val key = ((fact.copy?.value as? UiText.Message)?.key as? TeeUiCopyKey)?.key
                if (key != null) reached += key
            }
        }

        val cases = listOf(
            TeeReport.loading(),
            TeeReport.loading().copy(
                verdict = TeeVerdict.CONSISTENT,
                supplementaryIndicatorCount = 1,
            ),
        ) + TeeVerdict.entries.map { TeeReport.loading().copy(verdict = it) } +
            TeeTier.entries.map { TeeReport.loading().copy(tier = it) } +
            TeeTrustRoot.entries.map { TeeReport.loading().copy(trustRoot = it) }
        cases.forEach(::collect)

        assertEquals(
            TeeHeaderValueCopyKey.entries.toSet(),
            reached.filterIsInstance<TeeHeaderValueCopyKey>().toSet(),
        )
        assertEquals(reached.size, reached.filterIsInstance<TeeHeaderValueCopyKey>().size)
    }

    @Test
    fun `every grant finding key is reachable from structured grant evidence`() {
        val reached = mutableSetOf<TeeFindingCopyKey>()
        fun collect(
            probe: TeeGrantProbe,
            summaryVisibility: Boolean,
            grantVisibility: Boolean,
            missingKey: Boolean,
            level: TeeSignalLevel,
        ) {
            val report = TeeReport.loading().copy(
                summaryGrant = TeeGrantEvidence(probe, summaryVisibility, false),
                sections = listOf(
                    TeeEvidenceSection(
                        TeeEvidenceSectionKind.ATTESTATION,
                        listOf(
                            TeeEvidenceItem(
                                title = "grant",
                                body = "raw body",
                                level = level,
                                grant = TeeGrantEvidence(probe, grantVisibility, missingKey),
                            ),
                        ),
                    ),
                ),
            )
            val key = (
                (mapper.map(report, isExpanded = true).copy?.findingDetail as? UiText.Message)
                    ?.key as? TeeUiCopyKey
                )?.key as? TeeFindingCopyKey
            if (key != null) reached += key
        }

        repeat(
            times = 2,
        ) { index ->
            val visibility = index == 1
            collect(TeeGrantProbe.SELF_DOMAIN, visibility, false, false, TeeSignalLevel.FAIL)
            collect(TeeGrantProbe.SELF_DOMAIN, false, visibility, false, TeeSignalLevel.FAIL)
            collect(TeeGrantProbe.ISOLATED_DOMAIN, visibility, false, false, TeeSignalLevel.WARN)
            collect(TeeGrantProbe.ISOLATED_DOMAIN, false, visibility, false, TeeSignalLevel.FAIL)
            collect(TeeGrantProbe.ISOLATED_DOMAIN, false, false, visibility, TeeSignalLevel.FAIL)
            collect(TeeGrantProbe.ISOLATED_DOMAIN, false, false, false, TeeSignalLevel.WARN)
            collect(TeeGrantProbe.ISOLATED_DOMAIN, false, false, false, TeeSignalLevel.FAIL)
            collect(TeeGrantProbe.CALLER_BINDING, visibility, visibility, visibility, TeeSignalLevel.FAIL)
        }

        assertEquals(TeeFindingCopyKey.entries.toSet(), reached)
    }

    @Test
    fun `failed report producer carries typed collection failure item`() {
        val report = TeeReport.failed("raw failure detail")
        val failedItem = report.sections.single().items.single()
        assertEquals("Collection failure", failedItem.title)
        assertEquals("raw failure detail", failedItem.body)
        assertEquals(UiText.Literal("raw failure detail"), report.copy?.summary?.toUiText())
    }
}
