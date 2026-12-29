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

package com.eltavine.duckdetector.features.tee.domain

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.capability.attestation.domain.TeeCertificateItem
import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCardCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCollapsedCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceItemCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTrustCopyKey

data class TeeReport(
    val stage: TeeScanStage,
    val verdict: TeeVerdict,
    val tier: TeeTier,
    val headline: String,
    val summary: String,
    val collapsedSummary: String,
    val trustRoot: TeeTrustRoot,
    val localTrustChainLevel: TeeSignalLevel = TeeSignalLevel.INFO,
    val trustSummary: String,
    val tamperScore: Int,
    val evidenceCount: Int,
    val supplementaryIndicatorCount: Int = 0,
    val supplementaryReviewLevel: TeeSignalLevel = TeeSignalLevel.INFO,
    /** False when the native process-side probes did not run, so their silence says nothing. */
    val nativeProbesAvailable: Boolean = true,
    val keystoreCoverageLimited: Boolean = false,
    val signals: List<TeeSignal>,
    val sections: List<TeeEvidenceSection>,
    val certificates: List<TeeCertificateItem>,
    val rkpState: TeeRkpState = TeeRkpState(),
    val patchState: TeePatchState = TeePatchState(),
    val soterState: TeeSoterState = TeeSoterState(),
    val networkState: TeeNetworkState = TeeNetworkState(),
    val exportText: String = "",
    val failureMessage: String? = null,
    /** The grant evidence of the item [summary] quotes, when it quotes a grant probe's item. */
    val summaryGrant: TeeGrantEvidence? = null,
    /** Typed visible copy of the report; canonical English fields above remain for export/identity. */
    val copy: TeeReportCopy? = null,
) {
    companion object {
        fun loading(): TeeReport = TeeReport(
            stage = TeeScanStage.LOADING,
            verdict = TeeVerdict.LOADING,
            tier = TeeTier.UNKNOWN,
            headline = "TEE",
            summary = "Collecting local attestation and keystore evidence.",
            collapsedSummary = "Scanning",
            trustRoot = TeeTrustRoot.UNKNOWN,
            trustSummary = "Local trust path pending",
            tamperScore = 0,
            evidenceCount = 0,
            signals = emptyList(),
            sections = emptyList(),
            certificates = emptyList(),
            copy = TeeReportCopy(
                headline = DomainCopyText.Message(TeeReportCopyKey.HEADLINE_LOADING),
                summary = DomainCopyText.Message(TeeReportCopyKey.SUMMARY_LOADING),
                trustSummary = DomainCopyText.Message(TeeTrustCopyKey.PENDING),
                collapsedSummary = DomainCopyText.Message(TeeCollapsedCopyKey.LOADING),
            ),
        )

        fun failed(message: String): TeeReport = TeeReport(
            stage = TeeScanStage.FAILED,
            verdict = TeeVerdict.INCONCLUSIVE,
            tier = TeeTier.UNKNOWN,
            headline = "Local TEE verification failed",
            summary = message,
            collapsedSummary = "Scan failed",
            trustRoot = TeeTrustRoot.UNKNOWN,
            trustSummary = "Local trust path unavailable",
            tamperScore = 0,
            evidenceCount = 0,
            signals = emptyList(),
            sections = listOf(
                TeeEvidenceSection(
                    kind = TeeEvidenceSectionKind.CHECKS,
                    items = listOf(
                        TeeEvidenceItem(
                            title = "Collection failure",
                            body = message,
                            level = TeeSignalLevel.FAIL,
                            copy = TeeEvidenceItemCopy(
                                title = DomainCopyText.Message(TeeCardCopyKey.FAILED_COLLECTION_TITLE),
                                body = DomainCopyText.Literal(message),
                            ),
                        ),
                    ),
                ),
            ),
            certificates = emptyList(),
            failureMessage = message,
            copy = TeeReportCopy(
                headline = DomainCopyText.Message(TeeReportCopyKey.HEADLINE_FAILED),
                summary = DomainCopyText.Literal(message),
                trustSummary = DomainCopyText.Message(TeeTrustCopyKey.UNAVAILABLE),
                collapsedSummary = DomainCopyText.Message(TeeCollapsedCopyKey.FAILED),
                failureMessage = DomainCopyText.Literal(message),
            ),
        )
    }
}
