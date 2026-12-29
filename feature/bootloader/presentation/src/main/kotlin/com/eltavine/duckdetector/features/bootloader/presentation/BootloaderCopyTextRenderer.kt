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

package com.eltavine.duckdetector.features.bootloader.presentation

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyId
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyText
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey

/** Renders typed Bootloader runtime sentence descriptors into localized copy. */
internal fun renderBootloaderCopy(copy: BootloaderCopyText): UiText =
    renderBootloaderText(copy)

private fun renderBootloaderText(text: DomainCopyText<*>): UiText = when (text) {
    is DomainCopyText.Literal -> UiText.Literal(text.value)
    is DomainCopyText.Message -> UiText.Message(
        key = copyKey(text.key as? BootloaderCopyId ?: error("Non-Bootloader copy key")),
        args = text.args.map(::renderArg),
    )
    is DomainCopyText.Plural -> error("Bootloader copy does not produce plural descriptors")
    is DomainCopyText.Join -> error("Bootloader copy does not produce joined descriptors")
}

private fun renderArg(arg: DomainCopyArg<*>): TextArg = when (arg) {
    is DomainCopyArg.Literal -> TextArg.Literal(arg.value)
    is DomainCopyArg.Count -> TextArg.Count(arg.value)
    is DomainCopyArg.Nested -> TextArg.Nested(renderBootloaderText(arg.text))
    is DomainCopyArg.Extra<*> -> {
        val trustRoot = arg.value as? TeeTrustRoot ?: error("Unsupported Bootloader extra argument")
        TextArg.Nested(trustRowValue(trustRoot))
    }
}

private fun copyKey(id: BootloaderCopyId): BootloaderCopyKey = when (id) {
        BootloaderCopyId.STATE_UNKNOWN -> BootloaderCopyKey.STATE_UNKNOWN
        BootloaderCopyId.DETAIL_LOCK_ROOT -> BootloaderCopyKey.DETAIL_LOCK_ROOT
        BootloaderCopyId.DETAIL_LOCK_PROPERTIES -> BootloaderCopyKey.DETAIL_LOCK_PROPERTIES
        BootloaderCopyId.DETAIL_LOCK_NONE -> BootloaderCopyKey.DETAIL_LOCK_NONE
        BootloaderCopyId.DETAIL_TRUST_CHAIN -> BootloaderCopyKey.DETAIL_TRUST_CHAIN
        BootloaderCopyId.DETAIL_TRUST_FINGERPRINT -> BootloaderCopyKey.DETAIL_TRUST_FINGERPRINT
        BootloaderCopyId.DETAIL_ISSUER_MISMATCH -> BootloaderCopyKey.DETAIL_ISSUER_MISMATCH
        BootloaderCopyId.DETAIL_VALIDITY_EXPIRED_LEGACY -> BootloaderCopyKey.DETAIL_VALIDITY_EXPIRED_LEGACY
        BootloaderCopyId.DETAIL_VALIDITY_ENFORCED -> BootloaderCopyKey.DETAIL_VALIDITY_ENFORCED
        BootloaderCopyId.DETAIL_ATTESTATION_TIER_LENGTH -> BootloaderCopyKey.DETAIL_ATTESTATION_TIER_LENGTH
        BootloaderCopyId.DETAIL_ATTESTATION_TIER_CHALLENGE -> BootloaderCopyKey.DETAIL_ATTESTATION_TIER_CHALLENGE
        BootloaderCopyId.DETAIL_CHAIN_SIGNATURES -> BootloaderCopyKey.DETAIL_CHAIN_SIGNATURES
        BootloaderCopyId.DETAIL_CHAIN_GOOGLE_ROOT -> BootloaderCopyKey.DETAIL_CHAIN_GOOGLE_ROOT
        BootloaderCopyId.DETAIL_KEY_ATTESTATION_ROOTS -> BootloaderCopyKey.DETAIL_KEY_ATTESTATION_ROOTS
        BootloaderCopyId.VALUE_PARTITION_ENFORCING -> BootloaderCopyKey.VALUE_PARTITION_ENFORCING
        BootloaderCopyId.VALUE_PARTITION_LOGGING -> BootloaderCopyKey.VALUE_PARTITION_LOGGING
        BootloaderCopyId.VALUE_PARTITION_DISABLED -> BootloaderCopyKey.VALUE_PARTITION_DISABLED
        BootloaderCopyId.VALUE_WARRANTY_INTACT -> BootloaderCopyKey.VALUE_WARRANTY_INTACT
        BootloaderCopyId.VALUE_WARRANTY_TRIPPED -> BootloaderCopyKey.VALUE_WARRANTY_TRIPPED
        BootloaderCopyId.VALUE_EMPTY_INPUT_DIGEST -> BootloaderCopyKey.VALUE_EMPTY_INPUT_DIGEST
        BootloaderCopyId.SOURCE_REFLECTION -> BootloaderCopyKey.SOURCE_REFLECTION
        BootloaderCopyId.SOURCE_GETPROP -> BootloaderCopyKey.SOURCE_GETPROP
        BootloaderCopyId.SOURCE_JVM -> BootloaderCopyKey.SOURCE_JVM
        BootloaderCopyId.SOURCE_BUILD -> BootloaderCopyKey.SOURCE_BUILD
        BootloaderCopyId.SOURCE_NATIVE_LIBC -> BootloaderCopyKey.SOURCE_NATIVE_LIBC
        BootloaderCopyId.SOURCE_CMDLINE -> BootloaderCopyKey.SOURCE_CMDLINE
        BootloaderCopyId.SOURCE_BOOTCONFIG -> BootloaderCopyKey.SOURCE_BOOTCONFIG
        BootloaderCopyId.DETAIL_PROPERTY_SOURCE -> BootloaderCopyKey.DETAIL_PROPERTY_SOURCE
        BootloaderCopyId.DETAIL_PROPERTY_WARRANTY_SAMSUNG -> BootloaderCopyKey.DETAIL_PROPERTY_WARRANTY_SAMSUNG
        BootloaderCopyId.DETAIL_PROPERTY_WARRANTY_GENERIC -> BootloaderCopyKey.DETAIL_PROPERTY_WARRANTY_GENERIC
        BootloaderCopyId.DETAIL_PROPERTY_KNOX -> BootloaderCopyKey.DETAIL_PROPERTY_KNOX
        BootloaderCopyId.DETAIL_PROPERTY_VBMETA_DIGEST -> BootloaderCopyKey.DETAIL_PROPERTY_VBMETA_DIGEST
        BootloaderCopyId.DETAIL_PROPERTY_VBMETA_EMPTY_DIGEST -> BootloaderCopyKey.DETAIL_PROPERTY_VBMETA_EMPTY_DIGEST
        BootloaderCopyId.DETAIL_PROPERTY_VERITYMODE -> BootloaderCopyKey.DETAIL_PROPERTY_VERITYMODE
        BootloaderCopyId.DETAIL_PROPERTY_PARTITION -> BootloaderCopyKey.DETAIL_PROPERTY_PARTITION
        BootloaderCopyId.DETAIL_PROPERTY_CROSS_CHECKED -> BootloaderCopyKey.DETAIL_PROPERTY_CROSS_CHECKED
        BootloaderCopyId.DETAIL_PROPERTY_OBSERVED -> BootloaderCopyKey.DETAIL_PROPERTY_OBSERVED
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_UNAVAILABLE -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_UNAVAILABLE
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_VBMETA_MISMATCH -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_VBMETA_MISMATCH
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_VBMETA_MISSING -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_VBMETA_MISSING
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_HASH_ZEROS -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_HASH_ZEROS
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_KEY_ZEROS -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_KEY_ZEROS
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_FAILED -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_FAILED
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_UNVERIFIED -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_UNVERIFIED
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_VERIFIED_UNLOCKED -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_VERIFIED_UNLOCKED
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_PROP_UNAVAILABLE -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_PROP_UNAVAILABLE
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_NOT_COMPARED -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_NOT_COMPARED
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_NO_HASH -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_NO_HASH
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_RUNTIME_UNAVAILABLE -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_RUNTIME_UNAVAILABLE
        BootloaderCopyId.DETAIL_BOOT_CONSISTENCY_MATCHED -> BootloaderCopyKey.DETAIL_BOOT_CONSISTENCY_MATCHED
        BootloaderCopyId.SIGNAL_DESCRIPTION_RAW_BOOT_MISMATCH -> BootloaderCopyKey.SIGNAL_DESCRIPTION_RAW_BOOT_MISMATCH
        BootloaderCopyId.SIGNAL_VALUE_RAW_BOOT_MISMATCH -> BootloaderCopyKey.SIGNAL_VALUE_RAW_BOOT_MISMATCH
        BootloaderCopyId.SIGNAL_LABEL_RAW_BOOT_MISMATCH -> BootloaderCopyKey.SIGNAL_LABEL_RAW_BOOT_MISMATCH
        BootloaderCopyId.DETAIL_SIGNAL_RAW_BOOT_MISMATCH -> BootloaderCopyKey.DETAIL_SIGNAL_RAW_BOOT_MISMATCH
        BootloaderCopyId.BOOT_SOURCE_BOOTCONFIG -> BootloaderCopyKey.BOOT_SOURCE_BOOTCONFIG
        BootloaderCopyId.BOOT_SOURCE_CMDLINE -> BootloaderCopyKey.BOOT_SOURCE_CMDLINE
        BootloaderCopyId.SIGNAL_LABEL_VERIFIED_BOOT_COHERENCE -> BootloaderCopyKey.SIGNAL_LABEL_VERIFIED_BOOT_COHERENCE
        BootloaderCopyId.SIGNAL_DESCRIPTION_VERIFIED_BOOT_COHERENCE -> BootloaderCopyKey.SIGNAL_DESCRIPTION_VERIFIED_BOOT_COHERENCE
        BootloaderCopyId.SIGNAL_VALUE_CONTRADICTION -> BootloaderCopyKey.SIGNAL_VALUE_CONTRADICTION
        BootloaderCopyId.DETAIL_SIGNAL_VERIFIED_BOOT_COHERENCE -> BootloaderCopyKey.DETAIL_SIGNAL_VERIFIED_BOOT_COHERENCE
        BootloaderCopyId.SIGNAL_LABEL_BUILD_PROFILE_COHERENCE -> BootloaderCopyKey.SIGNAL_LABEL_BUILD_PROFILE_COHERENCE
        BootloaderCopyId.SIGNAL_DESCRIPTION_BUILD_PROFILE_COHERENCE -> BootloaderCopyKey.SIGNAL_DESCRIPTION_BUILD_PROFILE_COHERENCE
        BootloaderCopyId.DETAIL_SIGNAL_BUILD_PROFILE_COHERENCE -> BootloaderCopyKey.DETAIL_SIGNAL_BUILD_PROFILE_COHERENCE
        BootloaderCopyId.SIGNAL_LABEL_PARTITION_COHERENCE -> BootloaderCopyKey.SIGNAL_LABEL_PARTITION_COHERENCE
        BootloaderCopyId.SIGNAL_DESCRIPTION_PARTITION_COHERENCE -> BootloaderCopyKey.SIGNAL_DESCRIPTION_PARTITION_COHERENCE
        BootloaderCopyId.DETAIL_SIGNAL_PARTITION_STATE -> BootloaderCopyKey.DETAIL_SIGNAL_PARTITION_STATE
        BootloaderCopyId.DETAIL_SIGNAL_PARTITION_DISABLED -> BootloaderCopyKey.DETAIL_SIGNAL_PARTITION_DISABLED
        BootloaderCopyId.DETAIL_SIGNAL_PARTITION_LOGGING -> BootloaderCopyKey.DETAIL_SIGNAL_PARTITION_LOGGING
        BootloaderCopyId.SIGNAL_DESCRIPTION_SOURCE_MISMATCH -> BootloaderCopyKey.SIGNAL_DESCRIPTION_SOURCE_MISMATCH
        BootloaderCopyId.SIGNAL_VALUE_DIVERGED -> BootloaderCopyKey.SIGNAL_VALUE_DIVERGED
        BootloaderCopyId.DETAIL_SIGNAL_SOURCE_LINE -> BootloaderCopyKey.DETAIL_SIGNAL_SOURCE_LINE
        BootloaderCopyId.SIGNAL_DESCRIPTION_FRAMEWORK_DRIFT -> BootloaderCopyKey.SIGNAL_DESCRIPTION_FRAMEWORK_DRIFT
        BootloaderCopyId.SIGNAL_VALUE_DRIFT -> BootloaderCopyKey.SIGNAL_VALUE_DRIFT
        BootloaderCopyId.SIGNAL_LABEL_FRAMEWORK_DRIFT -> BootloaderCopyKey.SIGNAL_LABEL_FRAMEWORK_DRIFT
        BootloaderCopyId.DETAIL_SIGNAL_FRAMEWORK_DRIFT -> BootloaderCopyKey.DETAIL_SIGNAL_FRAMEWORK_DRIFT
        BootloaderCopyId.SIGNAL_LABEL_BUILD_TYPE_TAIL -> BootloaderCopyKey.SIGNAL_LABEL_BUILD_TYPE_TAIL
        BootloaderCopyId.SIGNAL_DESCRIPTION_BUILD_TYPE_TAIL -> BootloaderCopyKey.SIGNAL_DESCRIPTION_BUILD_TYPE_TAIL
        BootloaderCopyId.SIGNAL_VALUE_TYPE_DRIFT -> BootloaderCopyKey.SIGNAL_VALUE_TYPE_DRIFT
        BootloaderCopyId.DETAIL_SIGNAL_BUILD_TYPE_TAIL -> BootloaderCopyKey.DETAIL_SIGNAL_BUILD_TYPE_TAIL
        BootloaderCopyId.SIGNAL_LABEL_BUILD_TAGS_TAIL -> BootloaderCopyKey.SIGNAL_LABEL_BUILD_TAGS_TAIL
        BootloaderCopyId.SIGNAL_DESCRIPTION_BUILD_TAGS_TAIL -> BootloaderCopyKey.SIGNAL_DESCRIPTION_BUILD_TAGS_TAIL
        BootloaderCopyId.SIGNAL_VALUE_TAGS_DRIFT -> BootloaderCopyKey.SIGNAL_VALUE_TAGS_DRIFT
        BootloaderCopyId.DETAIL_SIGNAL_BUILD_TAGS_TAIL -> BootloaderCopyKey.DETAIL_SIGNAL_BUILD_TAGS_TAIL
        BootloaderCopyId.SIGNAL_LABEL_PROPERTY_BUILD_TYPE_TAIL -> BootloaderCopyKey.SIGNAL_LABEL_PROPERTY_BUILD_TYPE_TAIL
        BootloaderCopyId.SIGNAL_DESCRIPTION_PROPERTY_BUILD_TYPE_TAIL -> BootloaderCopyKey.SIGNAL_DESCRIPTION_PROPERTY_BUILD_TYPE_TAIL
        BootloaderCopyId.DETAIL_SIGNAL_PROPERTY_BUILD_TYPE_TAIL -> BootloaderCopyKey.DETAIL_SIGNAL_PROPERTY_BUILD_TYPE_TAIL
        BootloaderCopyId.SIGNAL_LABEL_PROPERTY_BUILD_TAGS_TAIL -> BootloaderCopyKey.SIGNAL_LABEL_PROPERTY_BUILD_TAGS_TAIL
        BootloaderCopyId.SIGNAL_DESCRIPTION_PROPERTY_BUILD_TAGS_TAIL -> BootloaderCopyKey.SIGNAL_DESCRIPTION_PROPERTY_BUILD_TAGS_TAIL
        BootloaderCopyId.DETAIL_SIGNAL_PROPERTY_BUILD_TAGS_TAIL -> BootloaderCopyKey.DETAIL_SIGNAL_PROPERTY_BUILD_TAGS_TAIL
        BootloaderCopyId.ROW_WIDEVINE_CREDENTIAL -> BootloaderCopyKey.ROW_WIDEVINE_CREDENTIAL
        BootloaderCopyId.ROW_WIDEVINE_PARITY -> BootloaderCopyKey.ROW_WIDEVINE_PARITY
        BootloaderCopyId.VALUE_UNSUPPORTED -> BootloaderCopyKey.VALUE_UNSUPPORTED
        BootloaderCopyId.VALUE_SECURITY_LEVEL_UNAVAILABLE -> BootloaderCopyKey.VALUE_SECURITY_LEVEL_UNAVAILABLE
        BootloaderCopyId.VALUE_WIDEVINE_SENTINEL_AND_LOWER_SESSION -> BootloaderCopyKey.VALUE_WIDEVINE_SENTINEL_AND_LOWER_SESSION
        BootloaderCopyId.VALUE_WIDEVINE_SENTINEL_SYSTEM_ID -> BootloaderCopyKey.VALUE_WIDEVINE_SENTINEL_SYSTEM_ID
        BootloaderCopyId.VALUE_WIDEVINE_LOWER_SESSION -> BootloaderCopyKey.VALUE_WIDEVINE_LOWER_SESSION
        BootloaderCopyId.VALUE_WIDEVINE_SESSION_INCONCLUSIVE -> BootloaderCopyKey.VALUE_WIDEVINE_SESSION_INCONCLUSIVE
        BootloaderCopyId.VALUE_WIDEVINE_SESSION_LEVEL_UNAVAILABLE -> BootloaderCopyKey.VALUE_WIDEVINE_SESSION_LEVEL_UNAVAILABLE
        BootloaderCopyId.VALUE_WIDEVINE_MAX_SESSION_CONSTRAINED -> BootloaderCopyKey.VALUE_WIDEVINE_MAX_SESSION_CONSTRAINED
        BootloaderCopyId.VALUE_WIDEVINE_SYSTEM_ID_UNAVAILABLE -> BootloaderCopyKey.VALUE_WIDEVINE_SYSTEM_ID_UNAVAILABLE
        BootloaderCopyId.VALUE_NATIVE_UNAVAILABLE -> BootloaderCopyKey.VALUE_NATIVE_UNAVAILABLE
        BootloaderCopyId.DETAIL_WIDEVINE_NO_VERDICT -> BootloaderCopyKey.DETAIL_WIDEVINE_NO_VERDICT
        BootloaderCopyId.DETAIL_WIDEVINE_CREDENTIAL -> BootloaderCopyKey.DETAIL_WIDEVINE_CREDENTIAL
        BootloaderCopyId.DETAIL_WIDEVINE_CREDENTIAL_ERRORS -> BootloaderCopyKey.DETAIL_WIDEVINE_CREDENTIAL_ERRORS
        BootloaderCopyId.DETAIL_WIDEVINE_CONTEXT_UNLOCKED -> BootloaderCopyKey.DETAIL_WIDEVINE_CONTEXT_UNLOCKED
        BootloaderCopyId.DETAIL_WIDEVINE_CONTEXT_LOCKED -> BootloaderCopyKey.DETAIL_WIDEVINE_CONTEXT_LOCKED
        BootloaderCopyId.DETAIL_WIDEVINE_CONTEXT_INCONCLUSIVE -> BootloaderCopyKey.DETAIL_WIDEVINE_CONTEXT_INCONCLUSIVE
        BootloaderCopyId.TOKEN_UNAVAILABLE -> BootloaderCopyKey.TOKEN_UNAVAILABLE
        BootloaderCopyId.TOKEN_AVAILABLE -> BootloaderCopyKey.TOKEN_AVAILABLE
        BootloaderCopyId.TOKEN_SUPPORTED -> BootloaderCopyKey.TOKEN_SUPPORTED
        BootloaderCopyId.TOKEN_UNSUPPORTED -> BootloaderCopyKey.TOKEN_UNSUPPORTED
        BootloaderCopyId.TOKEN_UNAVAILABLE_UPPER -> BootloaderCopyKey.TOKEN_UNAVAILABLE_UPPER
        BootloaderCopyId.DETAIL_WIDEVINE_PARITY_VALUES -> BootloaderCopyKey.DETAIL_WIDEVINE_PARITY_VALUES
        BootloaderCopyId.DETAIL_WIDEVINE_PARITY_NATIVE_UNAVAILABLE -> BootloaderCopyKey.DETAIL_WIDEVINE_PARITY_NATIVE_UNAVAILABLE
        BootloaderCopyId.DETAIL_WIDEVINE_PARITY_MISMATCH -> BootloaderCopyKey.DETAIL_WIDEVINE_PARITY_MISMATCH
        BootloaderCopyId.DETAIL_WIDEVINE_PARITY_PARTIAL -> BootloaderCopyKey.DETAIL_WIDEVINE_PARITY_PARTIAL
        BootloaderCopyId.DETAIL_WIDEVINE_METHOD_LINE -> BootloaderCopyKey.DETAIL_WIDEVINE_METHOD_LINE
        BootloaderCopyId.DETAIL_JOIN_SPACE -> BootloaderCopyKey.DETAIL_JOIN_SPACE
        BootloaderCopyId.VALUE_UNAVAILABLE -> BootloaderCopyKey.VALUE_UNAVAILABLE
        BootloaderCopyId.VALUE_ALIGNED -> BootloaderCopyKey.VALUE_ALIGNED
        BootloaderCopyId.VALUE_MISMATCH -> BootloaderCopyKey.VALUE_MISMATCH
        BootloaderCopyId.VALUE_CONSISTENT -> BootloaderCopyKey.VALUE_CONSISTENT
        BootloaderCopyId.VALUE_PARTIAL -> BootloaderCopyKey.VALUE_PARTIAL
        BootloaderCopyId.DETAIL_KEY_ATTESTATION_ROOT_AVAILABLE ->
            BootloaderCopyKey.DETAIL_KEY_ATTESTATION_ROOT_AVAILABLE
        BootloaderCopyId.DETAIL_JOIN_LINE -> BootloaderCopyKey.DETAIL_JOIN_LINE
    }
