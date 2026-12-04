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
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceSection
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceSectionKind
import com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode
import com.eltavine.duckdetector.features.tee.domain.TeeNetworkState
import com.eltavine.duckdetector.features.tee.domain.TeeReport
import com.eltavine.duckdetector.features.tee.domain.TeeRkpState
import com.eltavine.duckdetector.features.tee.domain.TeeScanStage
import com.eltavine.duckdetector.features.tee.domain.TeeSignal
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.presentation.model.TeeFooterActionId
import com.eltavine.duckdetector.features.tee.presentation.model.TeeHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeCardModelMapperHeaderTest {

    private val mapper = TeeCardModelMapper()

    @Test
    fun `header facts prefer tamper score when present`() {
        val model = mapper.map(
            report = TeeReport(
                stage = TeeScanStage.READY,
                verdict = TeeVerdict.TAMPERED,
                tier = TeeTier.TEE,
                headline = "Local anomaly indicators were detected",
                summary = "summary",
                collapsedSummary = "2 hard anomaly",
                trustRoot = TeeTrustRoot.GOOGLE,
                trustSummary = "Local trust path",
                tamperScore = 72,
                evidenceCount = 8,
                signals = listOf(
                    TeeSignal("Local chain", "Failed", TeeSignalLevel.FAIL),
                    TeeSignal("CRL", "Active", TeeSignalLevel.PASS),
                ),
                sections = listOf(
                    TeeEvidenceSection(
                        kind = TeeEvidenceSectionKind.CHECKS,
                        items = listOf(
                            TeeEvidenceItem("Keystore2", "Java-style reply", TeeSignalLevel.FAIL),
                        ),
                    ),
                ),
                certificates = emptyList(),
                rkpState = TeeRkpState(provisioned = false),
                networkState = TeeNetworkState(
                    mode = TeeNetworkMode.ACTIVE,
                    summary = "clean",
                ),
                exportText = "export",
            ),
            isExpanded = true,
        )

        assertEquals(
            listOf("Verdict", "Tier", "Trust", "Score"),
            model.headerFacts.map { it.label })
        assertEquals("72", model.headerFacts.last().value)
        assertTrue(model.factGroups.single().rows.single().value.contains("Java-style"))
        assertTrue(model.actions.none { it.id == TeeFooterActionId.RESCAN })
        assertEquals("export", model.exportText)
    }

    @Test
    fun `dashboard export includes certificate copy payloads but not other hidden diagnostics`() {
        val model = mapper.map(
            report = TeeReport.loading().copy(
                sections = listOf(
                    TeeEvidenceSection(
                        kind = TeeEvidenceSectionKind.TRUST,
                        items = listOf("Main", "StrongBox").map { label ->
                            TeeEvidenceItem(
                                "$label certificate chain", "compact $label", TeeSignalLevel.PASS,
                                hiddenCopyText = "Certificate Path: $label\n-----BEGIN CERTIFICATE-----\n$label\n-----END CERTIFICATE-----",
                                topic = com.eltavine.duckdetector.features.tee.domain.TeeEvidenceTopic.CERTIFICATE_PATH,
                            )
                        },
                    ),
                    TeeEvidenceSection(
                        kind = TeeEvidenceSectionKind.CHECKS,
                        items = listOf(TeeEvidenceItem("Keystore2", "compact", TeeSignalLevel.INFO,
                            hiddenCopyText = "private-debug-payload")),
                    ),
                ),
            ),
            isExpanded = false,
        )
        val rows = model.factGroups.first().rows
        assertEquals(listOf("compact Main", "compact StrongBox"), rows.map { it.value })
        assertEquals(rows.map { it.hiddenCopyText }, model.certificateDiagnostics)
        val block = model.toDetectorReport().blocks.filterIsInstance<com.eltavine.duckdetector.core.report.ReportBlock.Verbatim>()
            .single { it.title == "Certificate Path Diagnostics" }
        assertEquals(model.certificateDiagnostics.joinToString("\n\n"), block.lines.joinToString("\n"))
        assertTrue(model.toDetectorReport().blocks.filterIsInstance<com.eltavine.duckdetector.core.report.ReportBlock.Verbatim>()
            .none { it.lines.any { line -> line.contains("private-debug-payload") } })
    }

    @Test
    fun `skipped online refresh state no longer exposes enable action`() {
        val model = mapper.map(
            report = TeeReport(
                stage = TeeScanStage.READY,
                verdict = TeeVerdict.CONSISTENT,
                tier = TeeTier.TEE,
                headline = "Aligned",
                summary = "summary",
                collapsedSummary = "clean",
                trustRoot = TeeTrustRoot.GOOGLE,
                trustSummary = "Local trust path",
                tamperScore = 0,
                evidenceCount = 0,
                signals = emptyList(),
                sections = emptyList(),
                certificates = emptyList(),
                networkState = TeeNetworkState(
                    mode = TeeNetworkMode.SKIPPED,
                    summary = "Built-in revocation snapshot is active; online refresh is disabled in Settings.",
                    usedCache = true,
                ),
            ),
            isExpanded = false,
        )

        assertTrue(model.actions.none { it.label.contains("CRL", ignoreCase = true) })
        assertEquals(
            "Built-in revocation snapshot is active; online refresh is disabled in Settings.",
            model.networkState.summary,
        )
        assertEquals(DetectorStatus.info(InfoKind.SUPPORT), model.networkState.status)
    }

    @Test
    fun `google rkp trust root exposes compact rkp badge`() {
        val rkpModel = mapper.map(
            report = TeeReport(
                stage = TeeScanStage.READY,
                verdict = TeeVerdict.CONSISTENT,
                tier = TeeTier.TEE,
                headline = "Aligned",
                summary = "summary",
                collapsedSummary = "clean",
                trustRoot = TeeTrustRoot.GOOGLE,
                localTrustChainLevel = TeeSignalLevel.PASS,
                trustSummary = "Google root with remote key provisioning",
                tamperScore = 0,
                evidenceCount = 0,
                signals = emptyList(),
                sections = emptyList(),
                certificates = emptyList(),
                rkpState = TeeRkpState(
                    provisioned = true,
                    serverSigned = true,
                ),
            ),
            isExpanded = false,
        )
        val regularModel = mapper.map(
            report = TeeReport(
                stage = TeeScanStage.READY,
                verdict = TeeVerdict.CONSISTENT,
                tier = TeeTier.TEE,
                headline = "Aligned",
                summary = "summary",
                collapsedSummary = "clean",
                trustRoot = TeeTrustRoot.GOOGLE,
                trustSummary = "Google root",
                tamperScore = 0,
                evidenceCount = 0,
                signals = emptyList(),
                sections = emptyList(),
                certificates = emptyList(),
            ),
            isExpanded = false,
        )

        assertEquals("RKP", rkpModel.rkpBadgeLabel)
        assertNull(regularModel.rkpBadgeLabel)
    }

    @Test
    fun `supplementary local review keeps aligned verdict text but warns card status`() {
        val model = mapper.map(
            report = TeeReport(
                stage = TeeScanStage.READY,
                verdict = TeeVerdict.CONSISTENT,
                tier = TeeTier.TEE,
                headline = "Attestation aligned; local probes need review",
                summary = "Binder reply fingerprint matched a Java-hook style path. Attestation and trust-path checks still aligned.",
                collapsedSummary = "Aligned • local review",
                trustRoot = TeeTrustRoot.GOOGLE,
                trustSummary = "Local trust path",
                tamperScore = 10,
                evidenceCount = 1,
                supplementaryIndicatorCount = 1,
                supplementaryReviewLevel = TeeSignalLevel.WARN,
                signals = listOf(
                    TeeSignal(
                        "Signals",
                        "0 policy hard • 0 policy review • 1 local",
                        TeeSignalLevel.WARN
                    ),
                ),
                sections = listOf(
                    TeeEvidenceSection(
                        kind = TeeEvidenceSectionKind.CHECKS,
                        items = listOf(
                            TeeEvidenceItem(
                                "Keystore2",
                                "Binder reply fingerprint matched a Java-hook style path.",
                                TeeSignalLevel.FAIL,
                                hiddenCopyText = "copy-me",
                            ),
                        ),
                    ),
                ),
                certificates = emptyList(),
                networkState = TeeNetworkState(
                    mode = TeeNetworkMode.INACTIVE,
                    summary = "Offline-only verification",
                ),
            ),
            isExpanded = false,
        )

        assertEquals(DetectorStatus.warning(), model.status)
        assertEquals("Aligned + review", model.headerFacts.first { it.fact == TeeHeaderFact.VERDICT }.value)
        assertEquals("copy-me", model.factGroups.single().rows.single().hiddenCopyText)
    }

    @Test
    fun `rkp badge is hidden when local trust chain needs review`() {
        val model = mapper.map(
            report = TeeReport(
                stage = TeeScanStage.READY,
                verdict = TeeVerdict.SUSPICIOUS,
                tier = TeeTier.TEE,
                headline = "Review",
                summary = "summary",
                collapsedSummary = "review",
                trustRoot = TeeTrustRoot.GOOGLE,
                localTrustChainLevel = TeeSignalLevel.WARN,
                trustSummary = "Google root, chain needs review",
                tamperScore = 16,
                evidenceCount = 1,
                signals = emptyList(),
                sections = emptyList(),
                certificates = emptyList(),
                rkpState = TeeRkpState(
                    provisioned = true,
                    serverSigned = true,
                ),
            ),
            isExpanded = false,
        )

        assertNull(model.rkpBadgeLabel)
        assertEquals(
            DetectorStatus.warning(),
            model.headerFacts.single { it.fact == TeeHeaderFact.TRUST }.status
        )
    }

    @Test
    fun `header tier shows strongbox when report tier is strongbox`() {
        val model = mapper.map(
            report = TeeReport(
                stage = TeeScanStage.READY,
                verdict = TeeVerdict.CONSISTENT,
                tier = TeeTier.STRONGBOX,
                headline = "Aligned",
                summary = "summary",
                collapsedSummary = "clean",
                trustRoot = TeeTrustRoot.GOOGLE,
                trustSummary = "Google root",
                tamperScore = 0,
                evidenceCount = 0,
                signals = emptyList(),
                sections = emptyList(),
                certificates = emptyList(),
            ),
            isExpanded = false,
        )

        assertEquals("StrongBox", model.headerFacts.single { it.fact == TeeHeaderFact.TIER }.value)
    }
}
