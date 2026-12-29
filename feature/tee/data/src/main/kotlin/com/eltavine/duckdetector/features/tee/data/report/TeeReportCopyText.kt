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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.copy.TeeAnomalyCountCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCollapsedCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeHeaderValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTrustSummaryCopyKey

/**
 * Typed twins of `headlineFor`/`summaryFor`/`collapsedSummaryFor`/`trustSummaryFor`.
 *
 * These read only structured fields and typed item.signal body copy; they never inspect the
 * canonical English prose. Canonical strings stay the single source for export and fingerprinting.
 */
internal fun headlineCopyFor(
    verdict: TeeVerdict,
    supplementaryIndicators: List<TeeEvidenceItem>,
    nativeProbesAvailable: Boolean,
    keystoreCoverageLimited: Boolean = false,
): TeeText = DomainCopyText.Message(
    when (verdict) {
        TeeVerdict.CONSISTENT -> when {
            supplementaryIndicators.isNotEmpty() -> TeeReportCopyKey.HEADLINE_CONSISTENT_REVIEW
            !nativeProbesAvailable -> TeeReportCopyKey.HEADLINE_CONSISTENT_NATIVE_UNAVAILABLE
            keystoreCoverageLimited -> TeeReportCopyKey.HEADLINE_CONSISTENT_COVERAGE_LIMITED
            else -> TeeReportCopyKey.HEADLINE_CONSISTENT
        }

        TeeVerdict.TAMPERED -> TeeReportCopyKey.HEADLINE_TAMPERED
        TeeVerdict.SUSPICIOUS -> TeeReportCopyKey.HEADLINE_SUSPICIOUS
        TeeVerdict.BROKEN -> TeeReportCopyKey.HEADLINE_BROKEN
        TeeVerdict.INCONCLUSIVE -> TeeReportCopyKey.HEADLINE_INCONCLUSIVE
        TeeVerdict.LOADING -> TeeReportCopyKey.HEADLINE_LOADING
    }
)

/**
 * Typed summary, or null when the verdict quotes a legacy indicator item whose producer is not
 * migrated yet. Null means "no translated copy for this evidence-dependent summary"; it must not
 * silently fall back to an English sentence or a generic fallback while real evidence is quoted.
 */
internal fun summaryCopyFor(
    verdict: TeeVerdict,
    artifacts: TeeScanArtifacts,
    policyHardIndicators: List<TeeEvidenceItem>,
    policySoftIndicators: List<TeeEvidenceItem>,
    supplementaryIndicators: List<TeeEvidenceItem>,
    nativeProbesAvailable: Boolean,
    keystoreCoverageLimited: Boolean = false,
): TeeText? = when (verdict) {
    TeeVerdict.CONSISTENT -> {
        val source = supplementaryIndicators.highestPriority()
        if (source != null) {
            source.copy?.body?.let { body ->
                DomainCopyText.Message(
                    TeeReportCopyKey.SUMMARY_CONSISTENT_WITH_INDICATOR,
                    listOf(DomainCopyArg.Nested(body)),
                )
            }
        } else when {
            keystoreCoverageLimited -> DomainCopyText.Message(
                TeeReportCopyKey.SUMMARY_CONSISTENT_COVERAGE_LIMITED,
            )

            nativeProbesAvailable -> DomainCopyText.Message(
                TeeReportCopyKey.SUMMARY_CONSISTENT_NATIVE_AVAILABLE,
            )

            else -> DomainCopyText.Message(TeeReportCopyKey.SUMMARY_CONSISTENT_NATIVE_UNAVAILABLE)
        }
    }

    TeeVerdict.TAMPERED -> {
        val source = policyHardIndicators.firstOrNull()
        if (source == null) DomainCopyText.Message(TeeReportCopyKey.SUMMARY_TAMPERED_FALLBACK)
        else source.copy?.body
    }

    TeeVerdict.SUSPICIOUS -> {
        val source = policySoftIndicators.firstOrNull()
        if (source == null) DomainCopyText.Message(TeeReportCopyKey.SUMMARY_SUSPICIOUS_FALLBACK)
        else source.copy?.body
    }

    TeeVerdict.BROKEN -> artifacts.snapshot.errorMessage?.let(TeeText::Literal)
        ?: DomainCopyText.Message(TeeReportCopyKey.SUMMARY_BROKEN_FALLBACK)

    TeeVerdict.INCONCLUSIVE -> DomainCopyText.Message(TeeReportCopyKey.SUMMARY_INCONCLUSIVE)
    TeeVerdict.LOADING -> DomainCopyText.Message(TeeReportCopyKey.SUMMARY_LOADING)
}

internal fun collapsedSummaryCopyFor(
    verdict: TeeVerdict,
    policyHardIndicators: List<TeeEvidenceItem>,
    policySoftIndicators: List<TeeEvidenceItem>,
    supplementaryIndicators: List<TeeEvidenceItem>,
    nativeProbesAvailable: Boolean,
    keystoreCoverageLimited: Boolean = false,
): TeeText = when (verdict) {
    TeeVerdict.CONSISTENT -> DomainCopyText.Message(
        when {
            supplementaryIndicators.isNotEmpty() -> TeeCollapsedCopyKey.CONSISTENT_LOCAL_REVIEW
            !nativeProbesAvailable -> TeeCollapsedCopyKey.CONSISTENT_NATIVE_UNAVAILABLE
            keystoreCoverageLimited -> TeeCollapsedCopyKey.CONSISTENT_COVERAGE_LIMITED
            else -> TeeCollapsedCopyKey.CONSISTENT_ALIGNED
        }
    )

    TeeVerdict.TAMPERED -> DomainCopyText.Plural(
        TeeAnomalyCountCopyKey.TAMPERED,
        policyHardIndicators.size.toLong(),
        listOf(DomainCopyArg.Count(policyHardIndicators.size.toLong())),
    )

    TeeVerdict.SUSPICIOUS -> DomainCopyText.Plural(
        TeeAnomalyCountCopyKey.SUSPICIOUS,
        policySoftIndicators.size.toLong(),
        listOf(DomainCopyArg.Count(policySoftIndicators.size.toLong())),
    )

    TeeVerdict.BROKEN -> DomainCopyText.Message(TeeCollapsedCopyKey.BROKEN)
    TeeVerdict.INCONCLUSIVE -> DomainCopyText.Message(TeeCollapsedCopyKey.INCONCLUSIVE)
    TeeVerdict.LOADING -> DomainCopyText.Message(TeeCollapsedCopyKey.LOADING)
}

internal fun trustSummaryCopyFor(artifacts: TeeScanArtifacts): TeeText {
    val rootKey = when (normalizeTrustRoot(artifacts.trust.trustRoot)) {
        TeeTrustRoot.GOOGLE_RKP, TeeTrustRoot.GOOGLE -> TeeHeaderValueCopyKey.TRUST_ROOT_GOOGLE
        TeeTrustRoot.AOSP -> TeeHeaderValueCopyKey.TRUST_ROOT_AOSP
        TeeTrustRoot.FACTORY -> TeeHeaderValueCopyKey.TRUST_ROOT_FACTORY
        TeeTrustRoot.UNKNOWN -> TeeHeaderValueCopyKey.TRUST_ROOT_UNKNOWN
    }
    val chainKey = when {
        mainCertificatePathVerified(artifacts) -> TeeTrustSummaryCopyKey.CHAIN_VERIFIED
        artifacts.chainValidation.observationOnly && !artifacts.mainCrl.hasHardRevocation &&
            !hasLocalTrustReviewSignals(artifacts.trust) ->
            TeeTrustSummaryCopyKey.CHAIN_ISSUER_OBSERVED

        artifacts.chainValidation.unsupportedIssuer && !artifacts.mainCrl.hasHardRevocation ->
            TeeTrustSummaryCopyKey.CHAIN_ISSUER_UNVERIFIED

        else -> TeeTrustSummaryCopyKey.CHAIN_INVALID
    }
    val strongBoxKey = if (artifacts.strongBox.requested) when {
        artifacts.strongBox.crl?.hasHardRevocation == true ||
            hasLocalTrustReviewSignals(artifacts.strongBox.chainValidation.trust) ->
            TeeTrustSummaryCopyKey.STRONGBOX_INVALID

        strongBoxCertificatePathUnavailable(artifacts) ->
            TeeTrustSummaryCopyKey.STRONGBOX_UNAVAILABLE

        artifacts.strongBox.chainValidation.verified ->
            TeeTrustSummaryCopyKey.STRONGBOX_VERIFIED

        artifacts.strongBox.chainValidation.observationOnly ->
            TeeTrustSummaryCopyKey.STRONGBOX_ISSUER_OBSERVED

        artifacts.strongBox.chainValidation.unsupportedIssuer ->
            TeeTrustSummaryCopyKey.STRONGBOX_ISSUER_UNVERIFIED

        else -> TeeTrustSummaryCopyKey.STRONGBOX_INVALID
    } else null
    val rkpKey = when {
        artifacts.rkp.provisioned ->
            if (!mainCertificatePathVerified(artifacts)) TeeTrustSummaryCopyKey.RKP_INVALID_CHAIN
            else TeeTrustSummaryCopyKey.RKP_OBSERVED

        artifacts.rkp.consistencyIssue != null -> TeeTrustSummaryCopyKey.PROVISIONING_REVIEW
        else -> null
    }
    return DomainCopyText.Message(
        TeeTrustSummaryCopyKey.TEMPLATE,
        listOf(
            DomainCopyArg.Nested(DomainCopyText.Message(rootKey)),
            DomainCopyArg.Nested(DomainCopyText.Message(chainKey)),
            strongBoxKey?.let { DomainCopyArg.Nested(DomainCopyText.Message(it)) } ?: DomainCopyArg.Literal(""),
            rkpKey?.let { DomainCopyArg.Nested(DomainCopyText.Message(it)) } ?: DomainCopyArg.Literal(""),
        ),
    )
}
