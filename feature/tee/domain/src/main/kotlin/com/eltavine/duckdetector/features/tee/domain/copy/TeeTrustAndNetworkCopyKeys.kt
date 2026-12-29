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

package com.eltavine.duckdetector.features.tee.domain.copy

/** Parts of the local trust-path summary. */
enum class TeeTrustSummaryCopyKey : TeeCopyKey {
    TEMPLATE,
    CHAIN_VERIFIED,
    CHAIN_ISSUER_OBSERVED,
    CHAIN_ISSUER_UNVERIFIED,
    CHAIN_INVALID,
    STRONGBOX_VERIFIED,
    STRONGBOX_INVALID,
    STRONGBOX_UNAVAILABLE,
    STRONGBOX_ISSUER_OBSERVED,
    STRONGBOX_ISSUER_UNVERIFIED,
    RKP_OBSERVED,
    RKP_INVALID_CHAIN,
    PROVISIONING_REVIEW,
}

/** Trust-path placeholders used while the report is loading, failed, or pending. */
enum class TeeTrustCopyKey : TeeCopyKey {
    PENDING,
    UNAVAILABLE,
}

/** Summaries of the revocation network state. */
enum class TeeNetworkCopyKey : TeeCopyKey {
    NO_CHAIN,
    CONSENT_REQUIRED,
    DISABLED,
    REFRESHED,
    REFRESH_FAILED_FALLBACK,
    REVOCATION_NOT_IN_FEED,
    SUMMARY_WITH_VERDICT,
    FAILURE_TIMEOUT,
    FAILURE_HTTP,
    FAILURE_TLS,
    FAILURE_HOST,
    FAILURE_PARSE,
    FAILURE_CONNECTION,
    FAILURE_OTHER,
    EMBEDDED_PARSE_FAILED,
    EMBEDDED_LOAD_FAILED,
    EMBEDDED_FAILED,
}

/** Revocation verdicts whose wording depends on how many entries matched. */
enum class TeeNetworkPluralCopyKey : TeePluralCopyKey {
    REVOCATION_REVOKED,
}
