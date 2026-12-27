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

package com.eltavine.duckdetector.features.bootloader.presentation.copy

import com.eltavine.duckdetector.core.copy.CopyKey

/** Copy keys for the Bootloader card's pilot-migrated headline and header facts. */
enum class BootloaderCopyKey : CopyKey {
    TITLE,
    SUBTITLE_LOADING,
    SUBTITLE_FAILED,
    SUBTITLE_READY,
    VERDICT_LOADING,
    VERDICT_FAILED,
    VERDICT_CRITICAL,
    VERDICT_DRM_REVIEW,
    VERDICT_BOOT_REVIEW,
    VERDICT_LOCKED_ATTESTED,
    VERDICT_LOCKED_BY_PROPERTIES,
    VERDICT_LOCKED_WITHOUT_PROOF,
    VERDICT_INCONCLUSIVE,
    SUMMARY_LOADING,
    SUMMARY_FAILED,
    SUMMARY_DANGER,
    SUMMARY_WARNING,
    SUMMARY_PROPERTIES_ONLY,
    SUMMARY_UNAVAILABLE,
    SUMMARY_CLEAN,
    FACT_STATE,
    FACT_PROOF,
    FACT_TIER,
    FACT_TRUST,
    VALUE_PENDING,
    VALUE_ERROR,
    STATE_VERIFIED,
    STATE_CUSTOM,
    STATE_UNLOCKED,
    STATE_FAILED,
    STATE_LOCKED_UNKNOWN,
    STATE_UNKNOWN,
    PROOF_ATTESTATION,
    PROOF_PROPERTIES,
    PROOF_UNAVAILABLE,
    TIER_STRONGBOX,
    TIER_TEE,
    TIER_SOFTWARE,
    TIER_NONE,
    TIER_UNKNOWN,
    TRUST_GOOGLE,
    TRUST_RKP,
    TRUST_AOSP,
    TRUST_FACTORY,
    TRUST_UNKNOWN,
}
