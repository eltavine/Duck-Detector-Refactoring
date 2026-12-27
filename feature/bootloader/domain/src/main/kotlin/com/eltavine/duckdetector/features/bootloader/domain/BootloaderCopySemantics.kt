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

package com.eltavine.duckdetector.features.bootloader.domain

/**
 * Stable semantic identity of a finding row.
 *
 * Detector data assigns the kind from the finding's protocol id. Presentation maps the kind to
 * localized copy and never interprets the id or the canonical English words.
 */
enum class BootloaderFindingKind {
    BOOT_STATE,
    EVIDENCE_MODE,
    LOCK_STATE,
    TRUST_ROOT,
    ATTESTATION_UNAVAILABLE,
    ATTESTATION_TIER,
    ATTESTATION_CHAIN,
    ATTESTED_BOOT_STATE,
    ATTESTED_LOCK,
    ATTESTED_BOOT_HASH,
    ATTESTED_BOOT_KEY,
    VBMETA_DIGEST_MISMATCH,
    VBMETA_DIGEST_MISSING,
    BOOT_HASH_ALL_ZERO,
    BOOT_KEY_ALL_ZERO,
    BOOT_CONSISTENCY_CLEAN,
    WIDEVINE_CREDENTIAL,
    WIDEVINE_PROPERTY_PARITY,
    ;

    companion object {
        /** Protocol ids are the snake_case names of their kinds; unknown ids stay untyped. */
        fun fromId(id: String): BootloaderFindingKind? {
            return entries.firstOrNull { kind -> kind.name.equals(id, ignoreCase = true) }
        }
    }
}

/**
 * Stable semantic identity of a user-visible impact statement.
 *
 * The presentation layer uses the kind to choose localized copy. Detector semantics still own
 * when an impact is emitted and how severe it is.
 */
enum class BootloaderImpactKind {
    UNLOCKED,
    FAILED_VERIFICATION,
    SELF_SIGNED,
    ATTESTATION_CONTRADICTION,
    SAMSUNG_FUSE_TRIPPED,
    DEBUG_BUILD,
    PROPERTIES_ONLY,
    WIDEVINE_CREDENTIAL,
    WIDEVINE_PARITY,
    NO_ADVERSE_SIGNAL,
    CROSS_LAYER_CAUTION,
}

/**
 * Stable semantic identity of a detection method result.
 *
 * Labels, fixed explanations and status wording can then be localized without inspecting the
 * English text assembled by the data layer.
 */
enum class BootloaderMethodKind {
    KEY_ATTESTATION,
    CERTIFICATE_TRUST,
    BOOT_CONSISTENCY,
    PROPERTY_CATALOG,
    REFLECTION_API,
    GETPROP_SNAPSHOT,
    NATIVE_LIBC,
    RAW_BOOT_PARAMS,
    SOURCE_CONSISTENCY,
    CROSS_CHECK_RULES,
    WIDEVINE_CREDENTIAL,
}
