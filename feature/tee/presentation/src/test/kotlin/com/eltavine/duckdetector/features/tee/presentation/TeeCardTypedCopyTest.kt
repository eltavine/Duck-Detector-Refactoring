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

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.domain.TeeCertificateItem
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceSection
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceSectionKind
import com.eltavine.duckdetector.features.tee.domain.TeeGrantEvidence
import com.eltavine.duckdetector.features.tee.domain.TeeGrantProbe
import com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode
import com.eltavine.duckdetector.features.tee.domain.TeeNetworkState
import com.eltavine.duckdetector.features.tee.domain.TeeReport
import com.eltavine.duckdetector.features.tee.domain.TeeRkpState
import com.eltavine.duckdetector.features.tee.domain.TeeScanStage
import com.eltavine.duckdetector.features.tee.domain.TeeSignal
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.copy.TeeAnomalyCountCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCardCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceItemCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceSectionCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeFindingCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeHeaderValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeNetworkCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSignalCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTrustSummaryCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.TeeUiCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeCardTypedCopyTest {

    private val mapper = TeeCardModelMapper()

    @Test
    fun `typed report copy maps to resolved descriptors while canonical fields stay intact`() {
        val model = mapper.map(typedReport(), isExpanded = true)
        val copy = requireNotNull(model.copy)
        val expectedHeadline = UiText.Message(TeeUiCopyKey(TeeReportCopyKey.HEADLINE_TAMPERED))
        val expectedSummary = UiText.Plural(
            TeeUiCopyKey(TeeAnomalyCountCopyKey.TAMPERED),
            count = 2,
            args = listOf(TextArg.Count(2)),
        )
        val expectedTrust = UiText.Message(
            TeeUiCopyKey(TeeTrustSummaryCopyKey.TEMPLATE),
            listOf(
                TextArg.Nested(UiText.Message(TeeUiCopyKey(TeeHeaderValueCopyKey.TRUST_ROOT_GOOGLE))),
                TextArg.Literal(""),
            ),
        )

        assertEquals(UiText.Message(TeeUiCopyKey(TeeCardCopyKey.CARD_TITLE)), copy.title)
        assertEquals(expectedTrust, copy.subtitle)
        assertEquals(expectedHeadline, copy.verdict)
        assertEquals(expectedSummary, copy.summary)
        val headline = requireNotNull(model.typedCopy)
        assertTrue(headline === copy)
        assertEquals(
            UiText.Message(TeeUiCopyKey(TeeCardCopyKey.CARD_TITLE)),
            headline.title,
        )
        assertEquals(expectedHeadline, headline.verdict)
        assertEquals(expectedSummary, headline.summaryParagraphs.single())
        assertEquals(listOf(expectedSummary), headline.summaryParagraphs)
        assertNull(headline.findingDetail)
        assertEquals("TEE", model.title)
        assertEquals("Local trust path", model.subtitle)
        assertEquals("Local anomaly indicators were detected", model.verdict)
        assertEquals("2 hard anomalies", model.summary)
        assertEquals("RKP", model.rkpBadgeLabel)
        assertEquals(UiText.Message(TeeUiCopyKey(TeeCardCopyKey.RKP_BADGE)), copy.rkpBadgeLabel)
    }

    @Test
    fun `header labels are typed and enum values select keys instead of canonical prose`() {
        val model = mapper.map(typedReport(), isExpanded = true)
        assertEquals(
            listOf(
                TeeCardCopyKey.HEADER_VERDICT,
                TeeCardCopyKey.HEADER_TIER,
                TeeCardCopyKey.HEADER_TRUST,
                TeeCardCopyKey.HEADER_SCORE,
            ).map(::TeeUiCopyKey),
            model.headerFacts.map { (it.copy?.label as UiText.Message).key },
        )
        assertEquals(
            listOf(
                UiText.Message(TeeUiCopyKey(TeeHeaderValueCopyKey.VERDICT_TAMPERED)),
                UiText.Message(TeeUiCopyKey(TeeHeaderValueCopyKey.TIER_TEE)),
                UiText.Message(TeeUiCopyKey(TeeHeaderValueCopyKey.TRUST_ROOT_GOOGLE)),
                UiText.Literal("72"),
            ),
            model.headerFacts.map { it.copy?.value },
        )
        assertEquals(listOf("Tampered", "TEE", "Google", "72"), model.headerFacts.map { it.value })
    }

    @Test
    fun `signals and evidence rows keep raw technical literals inside typed descriptors`() {
        val model = mapper.map(typedReport(), isExpanded = true)
        val signals = model.highlightSignals
        assertEquals(2, signals.size)
        assertEquals(
            UiText.Message(TeeUiCopyKey(TeeCardCopyKey.HEADER_TRUST)),
            signals[0].copy?.label,
        )
        assertEquals(
            UiText.Plural(TeeUiCopyKey(TeeAnomalyCountCopyKey.TAMPERED), 2, listOf(TextArg.Count(2))),
            signals[0].copy?.value,
        )
        assertEquals("raw signal label", signals[0].label)
        assertEquals("raw signal value", signals[0].value)
        assertEquals(UiText.Literal("raw legacy label"), signals[1].copy?.label)
        assertEquals(UiText.Literal("raw legacy value"), signals[1].copy?.value)

        val group = model.factGroups.single()
        val row = group.rows.single()
        assertEquals("Checks", group.title)
        assertEquals(
            UiText.Message(TeeUiCopyKey(TeeEvidenceSectionCopyKey.CHECKS)),
            group.copy?.title,
        )
        assertEquals(
            UiText.Message(TeeUiCopyKey(TeeCardCopyKey.FAILED_COLLECTION_TITLE)),
            row.copy?.label,
        )
        assertEquals(
            UiText.Message(
                TeeUiCopyKey(TeeReportCopyKey.SUMMARY_TAMPERED_FALLBACK),
                listOf(TextArg.Nested(UiText.Literal("raw-hash")), TextArg.Literal("raw-tail")),
            ),
            row.copy?.value,
        )
        assertEquals("raw title", row.label)
        assertEquals("raw body", row.value)
        assertEquals("hidden-pem-payload", row.hiddenCopyText)
    }

    @Test
    fun `network summary and footer actions use typed keys and keep raw text`() {
        val model = mapper.map(typedReport(), isExpanded = true)
        assertEquals("Network", model.networkState.label)
        assertEquals("raw network summary", model.networkState.summary)
        assertEquals(
            UiText.Message(TeeUiCopyKey(TeeCardCopyKey.NETWORK_LABEL)),
            model.networkState.copy?.label,
        )
        assertEquals(
            UiText.Message(
                TeeUiCopyKey(TeeNetworkCopyKey.REFRESHED),
                listOf(TextArg.Nested(UiText.Literal("digest-raw"))),
            ),
            model.networkState.copy?.summary,
        )
        assertEquals(
            listOf(
                UiText.Message(TeeUiCopyKey(TeeCardCopyKey.ACTION_DETAILS)),
            ),
            model.actions.map { it.copy?.label },
        )
        val certificate = model.certificateSummary
        assertEquals("Certificate chain", certificate.label)
        assertEquals("0", certificate.count)
        assertEquals(
            UiText.Message(TeeUiCopyKey(TeeCardCopyKey.FACT_CERTIFICATE_CHAIN)),
            certificate.copy?.label,
        )
        assertEquals(UiText.Literal("0"), certificate.copy?.count)
    }

    @Test
    fun `legacy report fixtures without copy still render canonical literals without lookup`() {
        val legacy = typedReport().copy(
            copy = null,
            signals = emptyList(),
            sections = emptyList(),
            networkState = TeeNetworkState(mode = TeeNetworkMode.ACTIVE, summary = "raw network summary"),
        )
        val model = mapper.map(legacy, isExpanded = false)
        assertNull(model.copy)
        assertNull(model.typedCopy)
        assertEquals("TEE", model.title)
        assertEquals("Local trust path", model.subtitle)
        assertEquals(
            UiText.Message(TeeUiCopyKey(TeeCardCopyKey.NETWORK_LABEL)),
            model.networkState.copy?.label,
        )
        assertEquals(UiText.Literal("raw network summary"), model.networkState.copy?.summary)
    }

    @Test
    fun `certificates action wraps its nested typed label with the typed counter key`() {
        val certificate = TeeCertificateItem(
            slotLabel = "slot",
            subject = "subject",
            issuer = "issuer",
            serialNumber = "01",
            validFrom = "from",
            validUntil = "until",
            signatureAlgorithm = "alg",
            publicKeySummary = "key",
        )
        val model = mapper.map(typedReport().copy(certificates = listOf(certificate)), isExpanded = true)
        val action = model.actions.single { it.id.name == "CERTIFICATES" }
        assertEquals("Certificates", action.label)
        assertEquals("1", action.counter)
        assertEquals(
            UiText.Message(
                TeeUiCopyKey(TeeCardCopyKey.ACTION_WITH_COUNTER),
                listOf(
                    TextArg.Nested(UiText.Message(TeeUiCopyKey(TeeCardCopyKey.ACTION_CERTIFICATES))),
                    TextArg.Literal("1"),
                ),
            ),
            action.copy?.label,
        )
    }

    @Test
    fun `grant finding detail selects typed key from structured grant evidence`() {
        val report = typedReport().copy(
            sections = listOf(
                TeeEvidenceSection(
                    kind = TeeEvidenceSectionKind.ATTESTATION,
                    items = listOf(
                        TeeEvidenceItem(
                            title = "Grant",
                            body = "raw grant body",
                            level = TeeSignalLevel.FAIL,
                            grant = TeeGrantEvidence(
                                probe = TeeGrantProbe.SELF_DOMAIN,
                                namesKeyVisibility = false,
                                namesMissingKey = false,
                            ),
                        ),
                    ),
                ),
            ),
            summaryGrant = TeeGrantEvidence(TeeGrantProbe.SELF_DOMAIN, false, false),
        )
        val model = mapper.map(report, isExpanded = true)
        assertTrue(model.findingDetail!!.isNotBlank())
        assertEquals(
            UiText.Message(TeeUiCopyKey(TeeFindingCopyKey.GRANT_SELF_CHAIN)),
            model.copy?.findingDetail,
        )
        assertEquals(model.copy?.findingDetail, model.typedCopy?.findingDetail)
    }

    private fun typedReport(): TeeReport = TeeReport.loading().copy(
        stage = TeeScanStage.READY,
        verdict = TeeVerdict.TAMPERED,
        tier = TeeTier.TEE,
        headline = "Local anomaly indicators were detected",
        summary = "2 hard anomalies",
        collapsedSummary = "2 hard anomalies",
        trustRoot = TeeTrustRoot.GOOGLE,
        trustSummary = "Local trust path",
        localTrustChainLevel = TeeSignalLevel.PASS,
        tamperScore = 72,
        evidenceCount = 1,
        signals = listOf(
            TeeSignal(
                label = "raw signal label",
                value = "raw signal value",
                level = TeeSignalLevel.FAIL,
                copy = TeeSignalCopy(
                    label = DomainCopyText.Message<TeeCopyKey>(TeeCardCopyKey.HEADER_TRUST),
                    value = DomainCopyText.Plural<TeeCopyKey>(
                        TeeAnomalyCountCopyKey.TAMPERED,
                        2,
                        listOf(DomainCopyArg.Count(2)),
                    ),
                ),
            ),
            TeeSignal("raw legacy label", "raw legacy value", TeeSignalLevel.INFO),
        ),
        sections = listOf(
            TeeEvidenceSection(
                kind = TeeEvidenceSectionKind.CHECKS,
                items = listOf(
                    TeeEvidenceItem(
                        title = "raw title",
                        body = "raw body",
                        level = TeeSignalLevel.FAIL,
                        hiddenCopyText = "hidden-pem-payload",
                        copy = TeeEvidenceItemCopy(
                            title = DomainCopyText.Message<TeeCopyKey>(TeeCardCopyKey.FAILED_COLLECTION_TITLE),
                            body = DomainCopyText.Message<TeeCopyKey>(
                                TeeReportCopyKey.SUMMARY_TAMPERED_FALLBACK,
                                listOf(
                                    DomainCopyArg.Nested(DomainCopyText.Literal("raw-hash")),
                                    DomainCopyArg.Literal("raw-tail"),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        ),
        certificates = emptyList(),
        rkpState = TeeRkpState(provisioned = true),
        networkState = TeeNetworkState(
            mode = TeeNetworkMode.ACTIVE,
            summary = "raw network summary",
            summaryCopy = DomainCopyText.Message<TeeCopyKey>(
                TeeNetworkCopyKey.REFRESHED,
                listOf(DomainCopyArg.Nested(DomainCopyText.Literal("digest-raw"))),
            ),
        ),
        copy = TeeReportCopy(
            headline = DomainCopyText.Message<TeeCopyKey>(TeeReportCopyKey.HEADLINE_TAMPERED),
            summary = DomainCopyText.Plural<TeeCopyKey>(
                TeeAnomalyCountCopyKey.TAMPERED,
                2,
                listOf(DomainCopyArg.Count(2)),
            ),
            trustSummary = DomainCopyText.Message<TeeCopyKey>(
                TeeTrustSummaryCopyKey.TEMPLATE,
                listOf(
                    DomainCopyArg.Nested(DomainCopyText.Message<TeeCopyKey>(TeeHeaderValueCopyKey.TRUST_ROOT_GOOGLE)),
                    DomainCopyArg.Literal(""),
                ),
            ),
            collapsedSummary = DomainCopyText.Plural<TeeCopyKey>(
                TeeAnomalyCountCopyKey.TAMPERED,
                2,
                listOf(DomainCopyArg.Count(2)),
            ),
        ),
    )
}
