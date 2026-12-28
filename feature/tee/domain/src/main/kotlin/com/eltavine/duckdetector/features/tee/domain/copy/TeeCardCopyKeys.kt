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

/** Static chrome of the TEE detector card. */
enum class TeeCardCopyKey : TeeCopyKey {
    CARD_TITLE,
    HEADER_VERDICT,
    HEADER_TIER,
    HEADER_TRUST,
    HEADER_SCORE,
    SECTION_SIGNALS,
    SECTION_FACTS,
    ACTION_DETAILS,
    ACTION_CERTIFICATES,
    ACTION_WITH_COUNTER,
    FACT_CERTIFICATE_CHAIN,
    NETWORK_LABEL,
    RKP_BADGE,
    FAILED_COLLECTION_TITLE,
    ;

    override val resourceName: String
        get() = when (this) {
            ACTION_WITH_COUNTER -> "tee_footer_action_count"
            FACT_CERTIFICATE_CHAIN -> "tee_certificate_chain_title"
            else -> super.resourceName
        }
}

/** Values of the header fact cells that come from enums rather than free-form strings. */
enum class TeeHeaderValueCopyKey : TeeCopyKey {
    VERDICT_SCANNING,
    VERDICT_ALIGNED_LOCAL_REVIEW,
    VERDICT_ALIGNED,
    VERDICT_REVIEW,
    VERDICT_TAMPERED,
    VERDICT_BROKEN,
    VERDICT_MIXED,
    TIER_UNKNOWN,
    TIER_NONE,
    TIER_SOFTWARE,
    TIER_TEE,
    TIER_STRONGBOX,
    TRUST_ROOT_GOOGLE,
    TRUST_ROOT_AOSP,
    TRUST_ROOT_FACTORY,
    TRUST_ROOT_UNKNOWN,
}

/** Titles of the report's evidence section groups. */
enum class TeeEvidenceSectionCopyKey : TeeCopyKey {
    TRUST,
    ATTESTATION,
    CHECKS,
}
