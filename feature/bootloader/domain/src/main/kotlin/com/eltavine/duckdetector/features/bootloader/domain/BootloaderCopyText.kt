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

import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot

/**
 * Typed description of a fixed Bootloader runtime sentence.
 *
 * The data layer keeps the canonical English strings in [BootloaderFinding.detail],
 * [BootloaderFinding.value] and [BootloaderMethodResult.detail] for export. It additionally
 * attaches a typed copy descriptor when the sentence is assembled from Bootloader-owned fixed
 * wording. Presentation renders the descriptor through localized resources; raw evidence values
 * travel as [BootloaderCopyArg.Raw] and are never translated.
 */
data class BootloaderCopyText(
    val id: BootloaderCopyId,
    val args: List<BootloaderCopyArg> = emptyList(),
)

/** One argument of a localized Bootloader sentence. */
sealed interface BootloaderCopyArg {
    /** Raw evidence, a technical identifier, or an opaque producer error. */
    data class Raw(val value: String) : BootloaderCopyArg

    /** A numeric count rendered as text. */
    data class Count(val value: Int) : BootloaderCopyArg

    /** A nested fixed sentence. */
    data class Text(val value: BootloaderCopyText) : BootloaderCopyArg

    /** A trust-root classification rendered with the existing trust-root copy keys. */
    data class TrustRoot(val value: TeeTrustRoot) : BootloaderCopyArg
}

/**
 * Stable identity of every fixed Bootloader runtime sentence that is not already covered by
 * [BootloaderFindingKind], [BootloaderMethodKind] or [BootloaderImpactKind].
 *
 * Names match the presentation copy key where one already exists; the presentation mapper keeps
 * the translation explicit instead of reflecting on enum names.
 */
enum class BootloaderCopyId {
    STATE_UNKNOWN,

    DETAIL_LOCK_ROOT,
    DETAIL_LOCK_PROPERTIES,
    DETAIL_LOCK_NONE,
    DETAIL_TRUST_CHAIN,
    DETAIL_TRUST_FINGERPRINT,
    DETAIL_ISSUER_MISMATCH,
    DETAIL_VALIDITY_EXPIRED_LEGACY,
    DETAIL_VALIDITY_ENFORCED,

    DETAIL_ATTESTATION_TIER_LENGTH,
    DETAIL_ATTESTATION_TIER_CHALLENGE,
    DETAIL_CHAIN_SIGNATURES,
    DETAIL_CHAIN_GOOGLE_ROOT,
    DETAIL_KEY_ATTESTATION_ROOTS,

    VALUE_PARTITION_ENFORCING,
    VALUE_PARTITION_LOGGING,
    VALUE_PARTITION_DISABLED,
    VALUE_WARRANTY_INTACT,
    VALUE_WARRANTY_TRIPPED,
    VALUE_EMPTY_INPUT_DIGEST,

    SOURCE_REFLECTION,
    SOURCE_GETPROP,
    SOURCE_JVM,
    SOURCE_BUILD,
    SOURCE_NATIVE_LIBC,
    SOURCE_CMDLINE,
    SOURCE_BOOTCONFIG,

    DETAIL_PROPERTY_SOURCE,
    DETAIL_PROPERTY_WARRANTY_SAMSUNG,
    DETAIL_PROPERTY_WARRANTY_GENERIC,
    DETAIL_PROPERTY_KNOX,
    DETAIL_PROPERTY_VBMETA_DIGEST,
    DETAIL_PROPERTY_VBMETA_EMPTY_DIGEST,
    DETAIL_PROPERTY_VERITYMODE,
    DETAIL_PROPERTY_PARTITION,
    DETAIL_PROPERTY_CROSS_CHECKED,
    DETAIL_PROPERTY_OBSERVED,

    DETAIL_BOOT_CONSISTENCY_UNAVAILABLE,
    DETAIL_BOOT_CONSISTENCY_VBMETA_MISMATCH,
    DETAIL_BOOT_CONSISTENCY_VBMETA_MISSING,
    DETAIL_BOOT_CONSISTENCY_HASH_ZEROS,
    DETAIL_BOOT_CONSISTENCY_KEY_ZEROS,
    DETAIL_BOOT_CONSISTENCY_FAILED,
    DETAIL_BOOT_CONSISTENCY_UNVERIFIED,
    DETAIL_BOOT_CONSISTENCY_VERIFIED_UNLOCKED,
    DETAIL_BOOT_CONSISTENCY_PROP_UNAVAILABLE,
    DETAIL_BOOT_CONSISTENCY_NOT_COMPARED,
    DETAIL_BOOT_CONSISTENCY_NO_HASH,
    DETAIL_BOOT_CONSISTENCY_RUNTIME_UNAVAILABLE,
    DETAIL_BOOT_CONSISTENCY_MATCHED,

    SIGNAL_DESCRIPTION_RAW_BOOT_MISMATCH,
    SIGNAL_VALUE_RAW_BOOT_MISMATCH,
    SIGNAL_LABEL_RAW_BOOT_MISMATCH,
    DETAIL_SIGNAL_RAW_BOOT_MISMATCH,
    BOOT_SOURCE_BOOTCONFIG,
    BOOT_SOURCE_CMDLINE,

    SIGNAL_LABEL_VERIFIED_BOOT_COHERENCE,
    SIGNAL_DESCRIPTION_VERIFIED_BOOT_COHERENCE,
    SIGNAL_VALUE_CONTRADICTION,
    DETAIL_SIGNAL_VERIFIED_BOOT_COHERENCE,

    SIGNAL_LABEL_BUILD_PROFILE_COHERENCE,
    SIGNAL_DESCRIPTION_BUILD_PROFILE_COHERENCE,
    DETAIL_SIGNAL_BUILD_PROFILE_COHERENCE,

    SIGNAL_LABEL_PARTITION_COHERENCE,
    SIGNAL_DESCRIPTION_PARTITION_COHERENCE,
    DETAIL_SIGNAL_PARTITION_STATE,
    DETAIL_SIGNAL_PARTITION_DISABLED,
    DETAIL_SIGNAL_PARTITION_LOGGING,

    SIGNAL_DESCRIPTION_SOURCE_MISMATCH,
    SIGNAL_VALUE_DIVERGED,
    DETAIL_SIGNAL_SOURCE_LINE,

    SIGNAL_DESCRIPTION_FRAMEWORK_DRIFT,
    SIGNAL_VALUE_DRIFT,
    SIGNAL_LABEL_FRAMEWORK_DRIFT,
    DETAIL_SIGNAL_FRAMEWORK_DRIFT,

    SIGNAL_LABEL_BUILD_TYPE_TAIL,
    SIGNAL_DESCRIPTION_BUILD_TYPE_TAIL,
    SIGNAL_VALUE_TYPE_DRIFT,
    DETAIL_SIGNAL_BUILD_TYPE_TAIL,

    SIGNAL_LABEL_BUILD_TAGS_TAIL,
    SIGNAL_DESCRIPTION_BUILD_TAGS_TAIL,
    SIGNAL_VALUE_TAGS_DRIFT,
    DETAIL_SIGNAL_BUILD_TAGS_TAIL,

    SIGNAL_LABEL_PROPERTY_BUILD_TYPE_TAIL,
    SIGNAL_DESCRIPTION_PROPERTY_BUILD_TYPE_TAIL,
    DETAIL_SIGNAL_PROPERTY_BUILD_TYPE_TAIL,

    SIGNAL_LABEL_PROPERTY_BUILD_TAGS_TAIL,
    SIGNAL_DESCRIPTION_PROPERTY_BUILD_TAGS_TAIL,
    DETAIL_SIGNAL_PROPERTY_BUILD_TAGS_TAIL,

    ROW_WIDEVINE_CREDENTIAL,
    ROW_WIDEVINE_PARITY,
    VALUE_UNSUPPORTED,
    VALUE_SECURITY_LEVEL_UNAVAILABLE,
    VALUE_WIDEVINE_SENTINEL_AND_LOWER_SESSION,
    VALUE_WIDEVINE_SENTINEL_SYSTEM_ID,
    VALUE_WIDEVINE_LOWER_SESSION,
    VALUE_WIDEVINE_SESSION_INCONCLUSIVE,
    VALUE_WIDEVINE_SESSION_LEVEL_UNAVAILABLE,
    VALUE_WIDEVINE_MAX_SESSION_CONSTRAINED,
    VALUE_WIDEVINE_SYSTEM_ID_UNAVAILABLE,
    VALUE_NATIVE_UNAVAILABLE,

    DETAIL_WIDEVINE_NO_VERDICT,
    DETAIL_WIDEVINE_CREDENTIAL,
    DETAIL_WIDEVINE_CREDENTIAL_ERRORS,
    DETAIL_WIDEVINE_CONTEXT_UNLOCKED,
    DETAIL_WIDEVINE_CONTEXT_LOCKED,
    DETAIL_WIDEVINE_CONTEXT_INCONCLUSIVE,
    TOKEN_UNAVAILABLE,
    TOKEN_AVAILABLE,
    TOKEN_SUPPORTED,
    TOKEN_UNSUPPORTED,
    TOKEN_UNAVAILABLE_UPPER,
    DETAIL_WIDEVINE_PARITY_VALUES,
    DETAIL_WIDEVINE_PARITY_NATIVE_UNAVAILABLE,
    DETAIL_WIDEVINE_PARITY_MISMATCH,
    DETAIL_WIDEVINE_PARITY_PARTIAL,
    DETAIL_WIDEVINE_METHOD_LINE,

    DETAIL_JOIN_LINE,
    DETAIL_JOIN_SPACE,
    VALUE_UNAVAILABLE,
    VALUE_ALIGNED,
    VALUE_MISMATCH,
    VALUE_CONSISTENT,
    VALUE_PARTIAL,
    DETAIL_KEY_ATTESTATION_ROOT_AVAILABLE,
}

/** Builds a fixed copy descriptor bound to [id]. */
fun bootloaderCopy(id: BootloaderCopyId, vararg args: BootloaderCopyArg): BootloaderCopyText =
    BootloaderCopyText(id = id, args = args.toList())

/** Builds a raw literal argument for evidence values and technical identifiers. */
fun rawCopyArg(value: String): BootloaderCopyArg = BootloaderCopyArg.Raw(value)

/** Builds a count argument. */
fun countCopyArg(value: Int): BootloaderCopyArg = BootloaderCopyArg.Count(value)

/** Builds a nested copy argument. */
fun textCopyArg(value: BootloaderCopyText): BootloaderCopyArg = BootloaderCopyArg.Text(value)

/**
 * Joins non-null sentence fragments with the localized line template.
 * Returns null when there is nothing to join so callers keep their raw fallback.
 */
fun joinBootloaderCopyLines(parts: List<BootloaderCopyText?>): BootloaderCopyText? {
    val present = parts.filterNotNull()
    if (present.isEmpty()) return null
    return present.reduce { accumulated, next ->
        bootloaderCopy(
            BootloaderCopyId.DETAIL_JOIN_LINE,
            textCopyArg(accumulated),
            textCopyArg(next),
        )
    }
}

/** Joins non-null sentence fragments with the localized space template. */
fun joinBootloaderCopySpaces(parts: List<BootloaderCopyText>): BootloaderCopyText? {
    if (parts.isEmpty()) return null
    return parts.reduce { accumulated, next ->
        bootloaderCopy(
            BootloaderCopyId.DETAIL_JOIN_SPACE,
            textCopyArg(accumulated),
            textCopyArg(next),
        )
    }
}
