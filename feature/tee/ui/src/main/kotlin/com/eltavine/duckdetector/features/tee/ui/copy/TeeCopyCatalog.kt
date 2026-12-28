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

package com.eltavine.duckdetector.features.tee.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.tee.domain.copy.TeeAnomalyCountCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCardCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCollapsedCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceSectionCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeFindingCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeHeaderValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeNetworkCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeNetworkPluralCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTrustCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTrustSummaryCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.TeeUiCopyKey
import com.eltavine.duckdetector.features.tee.ui.R

/**
 * Binds every TEE copy key to one of the feature's own Android resources.
 *
 * Each surface keeps its own key enum and its own exhaustive binding block, so a new surface (for
 * example detail report rows or footer actions) can add a catalog member without touching the
 * existing ones. [AndroidCopyCatalog.merge] rejects duplicate keys.
 */
private fun <K : TeeCopyKey> bind(
    keys: List<K>,
    entry: (K) -> CopyEntry,
): AndroidCopyCatalog =
    AndroidCopyCatalog.from(keys.map(::TeeUiCopyKey)) { uiKey ->
        @Suppress("UNCHECKED_CAST")
        entry(uiKey.key as K)
    }

val TeeCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.merge(
    listOf(
        cardCatalog(),
        headerValueCatalog(),
        evidenceSectionCatalog(),
        reportCatalog(),
        collapsedCatalog(),
        anomalyCountCatalog(),
        trustSummaryCatalog(),
        trustCatalog(),
        networkCatalog(),
        networkPluralCatalog(),
        findingCatalog(),
        producerRowsCatalog(),
        producerIndicatorsCatalog(),
        producerValuesCatalog(),
        producerValuePluralsCatalog(),
        producerChecksCatalog(),
        producerCryptoCatalog(),
        producerSkipCatalog(),
        secondaryCatalog(),
    ),
)

private fun cardCatalog(): AndroidCopyCatalog =
    bind(TeeCardCopyKey.entries) { key ->
        when (key) {
            TeeCardCopyKey.CARD_TITLE -> CopyEntry.Text(R.string.tee_copy_card_title)
            TeeCardCopyKey.HEADER_VERDICT -> CopyEntry.Text(R.string.tee_copy_header_verdict)
            TeeCardCopyKey.HEADER_TIER -> CopyEntry.Text(R.string.tee_copy_header_tier)
            TeeCardCopyKey.HEADER_TRUST -> CopyEntry.Text(R.string.tee_copy_header_trust)
            TeeCardCopyKey.HEADER_SCORE -> CopyEntry.Text(R.string.tee_copy_header_score)
            TeeCardCopyKey.SECTION_SIGNALS -> CopyEntry.Text(R.string.tee_copy_section_signals)
            TeeCardCopyKey.SECTION_FACTS -> CopyEntry.Text(R.string.tee_copy_section_facts)
            TeeCardCopyKey.ACTION_DETAILS -> CopyEntry.Text(R.string.tee_copy_action_details)
            TeeCardCopyKey.ACTION_CERTIFICATES ->
                CopyEntry.Text(R.string.tee_copy_action_certificates)
            TeeCardCopyKey.ACTION_WITH_COUNTER ->
                CopyEntry.Text(R.string.tee_footer_action_count)
            TeeCardCopyKey.FACT_CERTIFICATE_CHAIN ->
                CopyEntry.Text(R.string.tee_certificate_chain_title)
            TeeCardCopyKey.NETWORK_LABEL -> CopyEntry.Text(R.string.tee_copy_network_label)
            TeeCardCopyKey.RKP_BADGE -> CopyEntry.Text(R.string.tee_copy_rkp_badge)
            TeeCardCopyKey.FAILED_COLLECTION_TITLE ->
                CopyEntry.Text(R.string.tee_copy_failed_collection_title)
        }
    }

private fun headerValueCatalog(): AndroidCopyCatalog =
    bind(TeeHeaderValueCopyKey.entries) { key ->
        when (key) {
            TeeHeaderValueCopyKey.VERDICT_SCANNING ->
                CopyEntry.Text(R.string.tee_copy_verdict_scanning)
            TeeHeaderValueCopyKey.VERDICT_ALIGNED_LOCAL_REVIEW ->
                CopyEntry.Text(R.string.tee_copy_verdict_aligned_local_review)
            TeeHeaderValueCopyKey.VERDICT_ALIGNED ->
                CopyEntry.Text(R.string.tee_copy_verdict_aligned)
            TeeHeaderValueCopyKey.VERDICT_REVIEW ->
                CopyEntry.Text(R.string.tee_copy_verdict_review)
            TeeHeaderValueCopyKey.VERDICT_TAMPERED ->
                CopyEntry.Text(R.string.tee_copy_verdict_tampered)
            TeeHeaderValueCopyKey.VERDICT_BROKEN ->
                CopyEntry.Text(R.string.tee_copy_verdict_broken)
            TeeHeaderValueCopyKey.VERDICT_MIXED ->
                CopyEntry.Text(R.string.tee_copy_verdict_mixed)
            TeeHeaderValueCopyKey.TIER_UNKNOWN -> CopyEntry.Text(R.string.tee_copy_tier_unknown)
            TeeHeaderValueCopyKey.TIER_NONE -> CopyEntry.Text(R.string.tee_copy_tier_none)
            TeeHeaderValueCopyKey.TIER_SOFTWARE ->
                CopyEntry.Text(R.string.tee_copy_tier_software)
            TeeHeaderValueCopyKey.TIER_TEE -> CopyEntry.Text(R.string.tee_copy_tier_tee)
            TeeHeaderValueCopyKey.TIER_STRONGBOX ->
                CopyEntry.Text(R.string.tee_copy_tier_strongbox)
            TeeHeaderValueCopyKey.TRUST_ROOT_GOOGLE ->
                CopyEntry.Text(R.string.tee_copy_trust_root_google)
            TeeHeaderValueCopyKey.TRUST_ROOT_AOSP ->
                CopyEntry.Text(R.string.tee_copy_trust_root_aosp)
            TeeHeaderValueCopyKey.TRUST_ROOT_FACTORY ->
                CopyEntry.Text(R.string.tee_copy_trust_root_factory)
            TeeHeaderValueCopyKey.TRUST_ROOT_UNKNOWN ->
                CopyEntry.Text(R.string.tee_copy_trust_root_unknown)
        }
    }

private fun evidenceSectionCatalog(): AndroidCopyCatalog =
    bind(TeeEvidenceSectionCopyKey.entries) { key ->
        when (key) {
            TeeEvidenceSectionCopyKey.TRUST -> CopyEntry.Text(R.string.tee_copy_trust)
            TeeEvidenceSectionCopyKey.ATTESTATION ->
                CopyEntry.Text(R.string.tee_copy_attestation)
            TeeEvidenceSectionCopyKey.CHECKS -> CopyEntry.Text(R.string.tee_copy_checks)
        }
    }

private fun reportCatalog(): AndroidCopyCatalog =
    bind(TeeReportCopyKey.entries) { key ->
        when (key) {
            TeeReportCopyKey.HEADLINE_CONSISTENT_REVIEW ->
                CopyEntry.Text(R.string.tee_copy_headline_consistent_review)
            TeeReportCopyKey.HEADLINE_CONSISTENT_NATIVE_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_headline_consistent_native_unavailable)
            TeeReportCopyKey.HEADLINE_CONSISTENT_COVERAGE_LIMITED ->
                CopyEntry.Text(R.string.tee_copy_headline_consistent_coverage_limited)
            TeeReportCopyKey.HEADLINE_CONSISTENT ->
                CopyEntry.Text(R.string.tee_copy_headline_consistent)
            TeeReportCopyKey.HEADLINE_TAMPERED ->
                CopyEntry.Text(R.string.tee_copy_headline_tampered)
            TeeReportCopyKey.HEADLINE_SUSPICIOUS ->
                CopyEntry.Text(R.string.tee_copy_headline_suspicious)
            TeeReportCopyKey.HEADLINE_BROKEN ->
                CopyEntry.Text(R.string.tee_copy_headline_broken)
            TeeReportCopyKey.HEADLINE_INCONCLUSIVE ->
                CopyEntry.Text(R.string.tee_copy_headline_inconclusive)
            TeeReportCopyKey.HEADLINE_LOADING ->
                CopyEntry.Text(R.string.tee_copy_headline_loading)
            TeeReportCopyKey.HEADLINE_FAILED ->
                CopyEntry.Text(R.string.tee_copy_headline_failed)
            TeeReportCopyKey.SUMMARY_CONSISTENT_WITH_INDICATOR ->
                CopyEntry.Text(R.string.tee_copy_summary_consistent_with_indicator)
            TeeReportCopyKey.SUMMARY_CONSISTENT_COVERAGE_LIMITED ->
                CopyEntry.Text(R.string.tee_copy_summary_consistent_coverage_limited)
            TeeReportCopyKey.SUMMARY_CONSISTENT_NATIVE_AVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_summary_consistent_native_available)
            TeeReportCopyKey.SUMMARY_CONSISTENT_NATIVE_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_summary_consistent_native_unavailable)
            TeeReportCopyKey.SUMMARY_TAMPERED_FALLBACK ->
                CopyEntry.Text(R.string.tee_copy_summary_tampered_fallback)
            TeeReportCopyKey.SUMMARY_SUSPICIOUS_FALLBACK ->
                CopyEntry.Text(R.string.tee_copy_summary_suspicious_fallback)
            TeeReportCopyKey.SUMMARY_BROKEN_FALLBACK ->
                CopyEntry.Text(R.string.tee_copy_summary_broken_fallback)
            TeeReportCopyKey.SUMMARY_INCONCLUSIVE ->
                CopyEntry.Text(R.string.tee_copy_summary_inconclusive)
            TeeReportCopyKey.SUMMARY_LOADING ->
                CopyEntry.Text(R.string.tee_copy_summary_loading)
        }
    }

private fun collapsedCatalog(): AndroidCopyCatalog =
    bind(TeeCollapsedCopyKey.entries) { key ->
        when (key) {
            TeeCollapsedCopyKey.CONSISTENT_LOCAL_REVIEW ->
                CopyEntry.Text(R.string.tee_copy_consistent_local_review)
            TeeCollapsedCopyKey.CONSISTENT_NATIVE_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_consistent_native_unavailable)
            TeeCollapsedCopyKey.CONSISTENT_COVERAGE_LIMITED ->
                CopyEntry.Text(R.string.tee_copy_consistent_coverage_limited)
            TeeCollapsedCopyKey.CONSISTENT_ALIGNED ->
                CopyEntry.Text(R.string.tee_copy_consistent_aligned)
            TeeCollapsedCopyKey.BROKEN -> CopyEntry.Text(R.string.tee_copy_broken)
            TeeCollapsedCopyKey.INCONCLUSIVE -> CopyEntry.Text(R.string.tee_copy_inconclusive)
            TeeCollapsedCopyKey.LOADING -> CopyEntry.Text(R.string.tee_copy_loading)
            TeeCollapsedCopyKey.FAILED -> CopyEntry.Text(R.string.tee_copy_failed)
        }
    }

private fun anomalyCountCatalog(): AndroidCopyCatalog =
    bind(TeeAnomalyCountCopyKey.entries) { key ->
        when (key) {
            TeeAnomalyCountCopyKey.TAMPERED -> CopyEntry.Plural(R.plurals.tee_copy_tampered)
            TeeAnomalyCountCopyKey.SUSPICIOUS -> CopyEntry.Plural(R.plurals.tee_copy_suspicious)
        }
    }

private fun trustSummaryCatalog(): AndroidCopyCatalog =
    bind(TeeTrustSummaryCopyKey.entries) { key ->
        when (key) {
            TeeTrustSummaryCopyKey.TEMPLATE -> CopyEntry.Text(R.string.tee_copy_template)
            TeeTrustSummaryCopyKey.CHAIN_VERIFIED ->
                CopyEntry.Text(R.string.tee_copy_chain_verified)
            TeeTrustSummaryCopyKey.CHAIN_ISSUER_OBSERVED ->
                CopyEntry.Text(R.string.tee_copy_chain_issuer_observed)
            TeeTrustSummaryCopyKey.CHAIN_ISSUER_UNVERIFIED ->
                CopyEntry.Text(R.string.tee_copy_chain_issuer_unverified)
            TeeTrustSummaryCopyKey.CHAIN_INVALID ->
                CopyEntry.Text(R.string.tee_copy_chain_invalid)
            TeeTrustSummaryCopyKey.STRONGBOX_VERIFIED ->
                CopyEntry.Text(R.string.tee_copy_strongbox_verified)
            TeeTrustSummaryCopyKey.STRONGBOX_INVALID ->
                CopyEntry.Text(R.string.tee_copy_strongbox_invalid)
            TeeTrustSummaryCopyKey.STRONGBOX_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_strongbox_unavailable)
            TeeTrustSummaryCopyKey.STRONGBOX_ISSUER_OBSERVED ->
                CopyEntry.Text(R.string.tee_copy_strongbox_issuer_observed)
            TeeTrustSummaryCopyKey.STRONGBOX_ISSUER_UNVERIFIED ->
                CopyEntry.Text(R.string.tee_copy_strongbox_issuer_unverified)
            TeeTrustSummaryCopyKey.RKP_OBSERVED ->
                CopyEntry.Text(R.string.tee_copy_rkp_observed)
            TeeTrustSummaryCopyKey.RKP_INVALID_CHAIN ->
                CopyEntry.Text(R.string.tee_copy_rkp_invalid_chain)
            TeeTrustSummaryCopyKey.PROVISIONING_REVIEW ->
                CopyEntry.Text(R.string.tee_copy_provisioning_review)
        }
    }

private fun trustCatalog(): AndroidCopyCatalog =
    bind(TeeTrustCopyKey.entries) { key ->
        when (key) {
            TeeTrustCopyKey.PENDING -> CopyEntry.Text(R.string.tee_copy_pending)
            TeeTrustCopyKey.UNAVAILABLE -> CopyEntry.Text(R.string.tee_copy_unavailable)
        }
    }

private fun networkCatalog(): AndroidCopyCatalog =
    bind(TeeNetworkCopyKey.entries) { key ->
        when (key) {
            TeeNetworkCopyKey.NO_CHAIN -> CopyEntry.Text(R.string.tee_copy_no_chain)
            TeeNetworkCopyKey.CONSENT_REQUIRED ->
                CopyEntry.Text(R.string.tee_copy_consent_required)
            TeeNetworkCopyKey.DISABLED -> CopyEntry.Text(R.string.tee_copy_disabled)
            TeeNetworkCopyKey.REFRESHED -> CopyEntry.Text(R.string.tee_copy_refreshed)
            TeeNetworkCopyKey.REFRESH_FAILED_FALLBACK ->
                CopyEntry.Text(R.string.tee_copy_refresh_failed_fallback)
            TeeNetworkCopyKey.REVOCATION_NOT_IN_FEED ->
                CopyEntry.Text(R.string.tee_copy_revocation_not_in_feed)
            TeeNetworkCopyKey.SUMMARY_WITH_VERDICT ->
                CopyEntry.Text(R.string.tee_copy_summary_with_verdict)
            TeeNetworkCopyKey.FAILURE_TIMEOUT ->
                CopyEntry.Text(R.string.tee_copy_failure_timeout)
            TeeNetworkCopyKey.FAILURE_HTTP ->
                CopyEntry.Text(R.string.tee_copy_failure_http)
            TeeNetworkCopyKey.FAILURE_TLS -> CopyEntry.Text(R.string.tee_copy_failure_tls)
            TeeNetworkCopyKey.FAILURE_HOST -> CopyEntry.Text(R.string.tee_copy_failure_host)
            TeeNetworkCopyKey.FAILURE_PARSE -> CopyEntry.Text(R.string.tee_copy_failure_parse)
            TeeNetworkCopyKey.FAILURE_CONNECTION ->
                CopyEntry.Text(R.string.tee_copy_failure_connection)
            TeeNetworkCopyKey.FAILURE_OTHER -> CopyEntry.Text(R.string.tee_copy_failure_other)
            TeeNetworkCopyKey.EMBEDDED_PARSE_FAILED ->
                CopyEntry.Text(R.string.tee_copy_embedded_parse_failed)
            TeeNetworkCopyKey.EMBEDDED_LOAD_FAILED ->
                CopyEntry.Text(R.string.tee_copy_embedded_load_failed)
            TeeNetworkCopyKey.EMBEDDED_FAILED ->
                CopyEntry.Text(R.string.tee_copy_embedded_failed)
        }
    }

private fun networkPluralCatalog(): AndroidCopyCatalog =
    bind(TeeNetworkPluralCopyKey.entries) { key ->
        when (key) {
            TeeNetworkPluralCopyKey.REVOCATION_REVOKED ->
                CopyEntry.Plural(R.plurals.tee_copy_revocation_revoked)
        }
    }

private fun findingCatalog(): AndroidCopyCatalog =
    bind(TeeFindingCopyKey.entries) { key ->
        when (key) {
            TeeFindingCopyKey.GRANT_SELF_KEY ->
                CopyEntry.Text(R.string.tee_copy_grant_self_key)
            TeeFindingCopyKey.GRANT_SELF_CHAIN ->
                CopyEntry.Text(R.string.tee_copy_grant_self_chain)
            TeeFindingCopyKey.GRANT_ISOLATED_KEY ->
                CopyEntry.Text(R.string.tee_copy_grant_isolated_key)
            TeeFindingCopyKey.GRANT_ISOLATED_CRASH ->
                CopyEntry.Text(R.string.tee_copy_grant_isolated_crash)
            TeeFindingCopyKey.GRANT_ISOLATED_CHAIN ->
                CopyEntry.Text(R.string.tee_copy_grant_isolated_chain)
            TeeFindingCopyKey.GRANT_CALLER_BINDING ->
                CopyEntry.Text(R.string.tee_copy_grant_caller_binding)
        }
    }
