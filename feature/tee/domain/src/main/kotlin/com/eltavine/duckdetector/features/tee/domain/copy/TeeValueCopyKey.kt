/*
 * Copyright 2026 Duck Apps Contributor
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

/**
 * Typed value templates for trust-path rows, attestation rows, and the summary signals.
 *
 * Values that originate as raw diagnostics (certificate details, issuer names, errors) travel as
 * [TeeTextArg.Literal] or [TeeText.Literal], never through an English lookup.
 */
enum class TeeValueCopyKey : TeeCopyKey {
    VAL_LIST_PAIR,
    VAL_LIST_COMMA_PAIR,
    VAL_LIST_SPACE_PAIR,
    VAL_UNAVAILABLE,
    VAL_NOT_APPLICABLE,
    VAL_VERIFIED,
    VAL_OBSERVED_ISSUER,
    VAL_UNVERIFIED_ISSUER,
    VAL_STRONGBOX_CHAIN_UNAVAILABLE,
    VAL_INVALID,
    VAL_RKP_OBSERVED_LOCAL_CHAIN_FAILED,
    VAL_RKP_OBSERVED_LOCAL_TRUST_REVIEW,
    VAL_RKP_PROVISIONED_LEAF,
    VAL_RKP_PROVISIONED,
    VAL_RKP_REVIEW_PROVISIONING,
    VAL_RKP_NOT_OBSERVED,
    VAL_CRL_SOURCE_ONLINE,
    VAL_CRL_SOURCE_BUILT_IN,
    VAL_CRL_SOURCE_UNAVAILABLE,
    VAL_CRL_STATUS_CLEAN,
    VAL_CRL_STATUS_MASS_ABUSE,
    VAL_BOOT_MISMATCH_DETAIL,
    VAL_BOOT_UNAVAILABLE_DETAIL,
    VAL_BOOT_MATCHED_DETAIL,
    VAL_BOOT_STATE_ONLY_DETAIL,
    VAL_BOOT_WITH_ISOLATED,
    VAL_TIER_ATTEST,
    VAL_TIER_KEYMASTER,
    VAL_TIER_STRONGBOX_ATTEST,
    VAL_VERSIONS,
    VAL_CHALLENGE_MATCHED,
    VAL_CHALLENGE_MATCHED_DETAIL,
    VAL_CHALLENGE_MISMATCH,
    VAL_CHALLENGE_MISMATCH_DETAIL,
    VAL_LOCK_LOCKED,
    VAL_LOCK_UNLOCKED,
    VAL_LOCK_UNKNOWN,
    VAL_BOOT_STATE_VERIFIED,
    VAL_BOOT_STATE_UNVERIFIED,
    VAL_BOOT_STATE_SELF_SIGNED,
    VAL_BOOT_STATE_FAILED,
    VAL_BOOT_STATE_UNKNOWN,
    VAL_DEVICE_NO_COMPARABLE_IDS,
    VAL_DEVICE_NOT_INCLUDED,
    VAL_DEVICE_UNIQUE_SUFFIX,
    VAL_PROP_ROLLBACK_RESISTANT,
    VAL_AUTH_NONE_REQUIRED,
    VAL_AUTH_WITH_TIMEOUT,
    VAL_AUTH_CONFIRMATION,
    VAL_AUTH_PRESENCE,
    VAL_AUTH_UNLOCKED,
    VAL_APPLICATION_RAW_ATTESTATION,
    VAL_CHAIN_LAYOUT,
    VAL_SIGNAL_POLICY_HARD,
    VAL_SIGNAL_POLICY_REVIEW,
    VAL_SIGNAL_LOCAL,
    VAL_SIGNAL_MODE_MATCHED,
    VAL_SIGNAL_MODE_REVIEW,
    VAL_GENERATE_MODE_FINGERPRINT,
    VAL_GENERATE_MODE_REVIEW_BODY,
    VAL_GENERATE_MODE_CLEAN_BODY,
    VAL_GENERATE_MODE_UNAVAILABLE_BODY,
    VAL_SIGNAL_BOOT_MISMATCH,
    VAL_SIGNAL_BOOT_PROCESS_MISMATCH,
    VAL_SIGNAL_BOOT_UNAVAILABLE,
    VAL_SIGNAL_BOOT_MATCHED,
    VAL_SIGNAL_BOOT_STATE_ONLY,
    VAL_SIGNAL_CRL_REVOKED,
    VAL_SIGNAL_CRL_MASS_ABUSE,
    VAL_SIGNAL_CRL_ONLINE,
    VAL_SIGNAL_CRL_BUILT_IN,
    VAL_SIGNAL_CRL_ERROR,
    VAL_SIGNAL_CRL_OFFLINE,
    VAL_KEYSTORE2_JAVA_REPLY,
    VAL_KEYSTORE2_NATIVE_REPLY,
    VAL_KEYSTORE2_ERROR_STATUS,
    VAL_KEYSTORE2_UNEXPECTED_REPLY,
}

/** Counted value fragments that use Android plural selection. */
enum class TeeValuePluralCopyKey : TeePluralCopyKey {
    VAL_CRL_REVOKED_COUNT,
    VAL_PACKAGE_COUNT,
    VAL_SIGNER_DIGEST_COUNT,
}
