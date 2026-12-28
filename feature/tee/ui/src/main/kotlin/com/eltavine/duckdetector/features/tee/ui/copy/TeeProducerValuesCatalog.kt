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

package com.eltavine.duckdetector.features.tee.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValuePluralCopyKey
import com.eltavine.duckdetector.features.tee.ui.R

/** Structured value templates and summary-signal values produced by TEE report data. */
internal fun producerValuesCatalog(): AndroidCopyCatalog =
    producerBind(TeeValueCopyKey.entries) { key ->
        when (key) {
            TeeValueCopyKey.VAL_LIST_PAIR -> CopyEntry.Text(R.string.tee_copy_val_list_pair)
            TeeValueCopyKey.VAL_LIST_COMMA_PAIR ->
                CopyEntry.Text(R.string.tee_copy_val_list_comma_pair)
            TeeValueCopyKey.VAL_LIST_SPACE_PAIR ->
                CopyEntry.Text(R.string.tee_copy_val_list_space_pair)
            TeeValueCopyKey.VAL_UNAVAILABLE -> CopyEntry.Text(R.string.tee_copy_val_unavailable)
            TeeValueCopyKey.VAL_NOT_APPLICABLE ->
                CopyEntry.Text(R.string.tee_copy_val_not_applicable)
            TeeValueCopyKey.VAL_VERIFIED -> CopyEntry.Text(R.string.tee_copy_val_verified)
            TeeValueCopyKey.VAL_OBSERVED_ISSUER ->
                CopyEntry.Text(R.string.tee_copy_val_observed_issuer)
            TeeValueCopyKey.VAL_UNVERIFIED_ISSUER ->
                CopyEntry.Text(R.string.tee_copy_val_unverified_issuer)
            TeeValueCopyKey.VAL_STRONGBOX_CHAIN_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_val_strongbox_chain_unavailable)
            TeeValueCopyKey.VAL_INVALID -> CopyEntry.Text(R.string.tee_copy_val_invalid)
            TeeValueCopyKey.VAL_RKP_OBSERVED_LOCAL_CHAIN_FAILED ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_observed_local_chain_failed)
            TeeValueCopyKey.VAL_RKP_OBSERVED_LOCAL_TRUST_REVIEW ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_observed_local_trust_review)
            TeeValueCopyKey.VAL_RKP_PROVISIONED_LEAF ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_provisioned_leaf)
            TeeValueCopyKey.VAL_RKP_PROVISIONED ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_provisioned)
            TeeValueCopyKey.VAL_RKP_REVIEW_PROVISIONING ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_review_provisioning)
            TeeValueCopyKey.VAL_RKP_NOT_OBSERVED ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_not_observed)
            TeeValueCopyKey.VAL_CRL_SOURCE_ONLINE ->
                CopyEntry.Text(R.string.tee_copy_val_crl_source_online)
            TeeValueCopyKey.VAL_CRL_SOURCE_BUILT_IN ->
                CopyEntry.Text(R.string.tee_copy_val_crl_source_built_in)
            TeeValueCopyKey.VAL_CRL_SOURCE_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_val_crl_source_unavailable)
            TeeValueCopyKey.VAL_CRL_STATUS_CLEAN ->
                CopyEntry.Text(R.string.tee_copy_val_crl_status_clean)
            TeeValueCopyKey.VAL_CRL_STATUS_MASS_ABUSE ->
                CopyEntry.Text(R.string.tee_copy_val_crl_status_mass_abuse)
            TeeValueCopyKey.VAL_BOOT_MISMATCH_DETAIL ->
                CopyEntry.Text(R.string.tee_copy_val_boot_mismatch_detail)
            TeeValueCopyKey.VAL_BOOT_UNAVAILABLE_DETAIL ->
                CopyEntry.Text(R.string.tee_copy_val_boot_unavailable_detail)
            TeeValueCopyKey.VAL_BOOT_MATCHED_DETAIL ->
                CopyEntry.Text(R.string.tee_copy_val_boot_matched_detail)
            TeeValueCopyKey.VAL_BOOT_STATE_ONLY_DETAIL ->
                CopyEntry.Text(R.string.tee_copy_val_boot_state_only_detail)
            TeeValueCopyKey.VAL_BOOT_WITH_ISOLATED ->
                CopyEntry.Text(R.string.tee_copy_val_boot_with_isolated)
            TeeValueCopyKey.VAL_TIER_ATTEST ->
                CopyEntry.Text(R.string.tee_copy_val_tier_attest)
            TeeValueCopyKey.VAL_TIER_KEYMASTER ->
                CopyEntry.Text(R.string.tee_copy_val_tier_keymaster)
            TeeValueCopyKey.VAL_TIER_STRONGBOX_ATTEST ->
                CopyEntry.Text(R.string.tee_copy_val_tier_strongbox_attest)
            TeeValueCopyKey.VAL_VERSIONS -> CopyEntry.Text(R.string.tee_copy_val_versions)
            TeeValueCopyKey.VAL_CHALLENGE_MATCHED ->
                CopyEntry.Text(R.string.tee_copy_val_challenge_matched)
            TeeValueCopyKey.VAL_CHALLENGE_MATCHED_DETAIL ->
                CopyEntry.Text(R.string.tee_copy_val_challenge_matched_detail)
            TeeValueCopyKey.VAL_CHALLENGE_MISMATCH ->
                CopyEntry.Text(R.string.tee_copy_val_challenge_mismatch)
            TeeValueCopyKey.VAL_CHALLENGE_MISMATCH_DETAIL ->
                CopyEntry.Text(R.string.tee_copy_val_challenge_mismatch_detail)
            TeeValueCopyKey.VAL_LOCK_LOCKED -> CopyEntry.Text(R.string.tee_copy_val_lock_locked)
            TeeValueCopyKey.VAL_LOCK_UNLOCKED ->
                CopyEntry.Text(R.string.tee_copy_val_lock_unlocked)
            TeeValueCopyKey.VAL_LOCK_UNKNOWN -> CopyEntry.Text(R.string.tee_copy_val_lock_unknown)
            TeeValueCopyKey.VAL_BOOT_STATE_VERIFIED ->
                CopyEntry.Text(R.string.tee_copy_val_boot_state_verified)
            TeeValueCopyKey.VAL_BOOT_STATE_UNVERIFIED ->
                CopyEntry.Text(R.string.tee_copy_val_boot_state_unverified)
            TeeValueCopyKey.VAL_BOOT_STATE_SELF_SIGNED ->
                CopyEntry.Text(R.string.tee_copy_val_boot_state_self_signed)
            TeeValueCopyKey.VAL_BOOT_STATE_FAILED ->
                CopyEntry.Text(R.string.tee_copy_val_boot_state_failed)
            TeeValueCopyKey.VAL_BOOT_STATE_UNKNOWN ->
                CopyEntry.Text(R.string.tee_copy_val_boot_state_unknown)
            TeeValueCopyKey.VAL_DEVICE_NO_COMPARABLE_IDS ->
                CopyEntry.Text(R.string.tee_copy_val_device_no_comparable_ids)
            TeeValueCopyKey.VAL_DEVICE_NOT_INCLUDED ->
                CopyEntry.Text(R.string.tee_copy_val_device_not_included)
            TeeValueCopyKey.VAL_DEVICE_UNIQUE_SUFFIX ->
                CopyEntry.Text(R.string.tee_copy_val_device_unique_suffix)
            TeeValueCopyKey.VAL_PROP_ROLLBACK_RESISTANT ->
                CopyEntry.Text(R.string.tee_copy_val_prop_rollback_resistant)
            TeeValueCopyKey.VAL_AUTH_NONE_REQUIRED ->
                CopyEntry.Text(R.string.tee_copy_val_auth_none_required)
            TeeValueCopyKey.VAL_AUTH_WITH_TIMEOUT ->
                CopyEntry.Text(R.string.tee_copy_val_auth_with_timeout)
            TeeValueCopyKey.VAL_AUTH_CONFIRMATION ->
                CopyEntry.Text(R.string.tee_copy_val_auth_confirmation)
            TeeValueCopyKey.VAL_AUTH_PRESENCE ->
                CopyEntry.Text(R.string.tee_copy_val_auth_presence)
            TeeValueCopyKey.VAL_AUTH_UNLOCKED ->
                CopyEntry.Text(R.string.tee_copy_val_auth_unlocked)
            TeeValueCopyKey.VAL_APPLICATION_RAW_ATTESTATION ->
                CopyEntry.Text(R.string.tee_copy_val_application_raw_attestation)
            TeeValueCopyKey.VAL_CHAIN_LAYOUT ->
                CopyEntry.Text(R.string.tee_copy_val_chain_layout)
            TeeValueCopyKey.VAL_SIGNAL_POLICY_HARD ->
                CopyEntry.Text(R.string.tee_copy_val_signal_policy_hard)
            TeeValueCopyKey.VAL_SIGNAL_POLICY_REVIEW ->
                CopyEntry.Text(R.string.tee_copy_val_signal_policy_review)
            TeeValueCopyKey.VAL_SIGNAL_LOCAL ->
                CopyEntry.Text(R.string.tee_copy_val_signal_local)
            TeeValueCopyKey.VAL_SIGNAL_MODE_MATCHED ->
                CopyEntry.Text(R.string.tee_copy_val_signal_mode_matched)
            TeeValueCopyKey.VAL_SIGNAL_MODE_REVIEW ->
                CopyEntry.Text(R.string.tee_copy_val_signal_mode_review)
            TeeValueCopyKey.VAL_GENERATE_MODE_FINGERPRINT ->
                CopyEntry.Text(R.string.tee_copy_val_generate_mode_fingerprint)
            TeeValueCopyKey.VAL_GENERATE_MODE_REVIEW_BODY ->
                CopyEntry.Text(R.string.tee_copy_val_generate_mode_review_body)
            TeeValueCopyKey.VAL_GENERATE_MODE_CLEAN_BODY ->
                CopyEntry.Text(R.string.tee_copy_val_generate_mode_clean_body)
            TeeValueCopyKey.VAL_GENERATE_MODE_UNAVAILABLE_BODY ->
                CopyEntry.Text(R.string.tee_copy_val_generate_mode_unavailable_body)
            TeeValueCopyKey.VAL_SIGNAL_BOOT_MISMATCH ->
                CopyEntry.Text(R.string.tee_copy_val_signal_boot_mismatch)
            TeeValueCopyKey.VAL_SIGNAL_BOOT_PROCESS_MISMATCH ->
                CopyEntry.Text(R.string.tee_copy_val_signal_boot_process_mismatch)
            TeeValueCopyKey.VAL_SIGNAL_BOOT_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_val_signal_boot_unavailable)
            TeeValueCopyKey.VAL_SIGNAL_BOOT_MATCHED ->
                CopyEntry.Text(R.string.tee_copy_val_signal_boot_matched)
            TeeValueCopyKey.VAL_SIGNAL_BOOT_STATE_ONLY ->
                CopyEntry.Text(R.string.tee_copy_val_signal_boot_state_only)
            TeeValueCopyKey.VAL_SIGNAL_CRL_REVOKED ->
                CopyEntry.Text(R.string.tee_copy_val_signal_crl_revoked)
            TeeValueCopyKey.VAL_SIGNAL_CRL_MASS_ABUSE ->
                CopyEntry.Text(R.string.tee_copy_val_signal_crl_mass_abuse)
            TeeValueCopyKey.VAL_SIGNAL_CRL_ONLINE ->
                CopyEntry.Text(R.string.tee_copy_val_signal_crl_online)
            TeeValueCopyKey.VAL_SIGNAL_CRL_BUILT_IN ->
                CopyEntry.Text(R.string.tee_copy_val_signal_crl_built_in)
            TeeValueCopyKey.VAL_SIGNAL_CRL_ERROR ->
                CopyEntry.Text(R.string.tee_copy_val_signal_crl_error)
            TeeValueCopyKey.VAL_SIGNAL_CRL_OFFLINE ->
                CopyEntry.Text(R.string.tee_copy_val_signal_crl_offline)
            TeeValueCopyKey.VAL_KEYSTORE2_JAVA_REPLY ->
                CopyEntry.Text(R.string.tee_copy_val_keystore2_java_reply)
            TeeValueCopyKey.VAL_KEYSTORE2_NATIVE_REPLY ->
                CopyEntry.Text(R.string.tee_copy_val_keystore2_native_reply)
            TeeValueCopyKey.VAL_KEYSTORE2_ERROR_STATUS ->
                CopyEntry.Text(R.string.tee_copy_val_keystore2_error_status)
            TeeValueCopyKey.VAL_KEYSTORE2_UNEXPECTED_REPLY ->
                CopyEntry.Text(R.string.tee_copy_val_keystore2_unexpected_reply)
            TeeValueCopyKey.VAL_CERT_SLOT ->
                CopyEntry.Text(R.string.tee_copy_val_cert_slot)
            TeeValueCopyKey.VAL_LIST_COMMA_SPACE_PAIR ->
                CopyEntry.Text(R.string.tee_copy_val_list_comma_space_pair)
            TeeValueCopyKey.VAL_TIMING_SKIP_KNOWN_MODULE_ROW ->
                CopyEntry.Text(R.string.tee_copy_val_timing_skip_known_module_row)
            TeeValueCopyKey.VAL_TIMING_SKIP_PRIVATE_BINDER_ROW ->
                CopyEntry.Text(R.string.tee_copy_val_timing_skip_private_binder_row)
            TeeValueCopyKey.VAL_CERT_DIAGNOSTIC ->
                CopyEntry.Text(R.string.tee_copy_val_cert_diagnostic)
            TeeValueCopyKey.VAL_CERT_ISSUER_OBSERVATION_ONLY ->
                CopyEntry.Text(R.string.tee_copy_val_cert_issuer_observation_only)
            TeeValueCopyKey.VAL_CERT_ISSUER_UNCONFIRMED ->
                CopyEntry.Text(R.string.tee_copy_val_cert_issuer_unconfirmed)
            TeeValueCopyKey.VAL_CERT_ISSUER_NOT_EVALUATED ->
                CopyEntry.Text(R.string.tee_copy_val_cert_issuer_not_evaluated)
            TeeValueCopyKey.VAL_CERT_CRL_CLEAN ->
                CopyEntry.Text(R.string.tee_copy_val_cert_crl_clean)
            TeeValueCopyKey.VAL_DEVICE_LABEL_BRAND ->
                CopyEntry.Text(R.string.tee_copy_val_device_label_brand)
            TeeValueCopyKey.VAL_DEVICE_LABEL_DEVICE ->
                CopyEntry.Text(R.string.tee_copy_val_device_label_device)
            TeeValueCopyKey.VAL_DEVICE_LABEL_PRODUCT ->
                CopyEntry.Text(R.string.tee_copy_val_device_label_product)
            TeeValueCopyKey.VAL_DEVICE_LABEL_MANUFACTURER ->
                CopyEntry.Text(R.string.tee_copy_val_device_label_manufacturer)
            TeeValueCopyKey.VAL_DEVICE_LABEL_MODEL ->
                CopyEntry.Text(R.string.tee_copy_val_device_label_model)
            TeeValueCopyKey.VAL_DEVICE_LABEL_SERIAL ->
                CopyEntry.Text(R.string.tee_copy_val_device_label_serial)
            TeeValueCopyKey.VAL_DEVICE_LABEL_IMEI ->
                CopyEntry.Text(R.string.tee_copy_val_device_label_imei)
            TeeValueCopyKey.VAL_DEVICE_LABEL_SECOND_IMEI ->
                CopyEntry.Text(R.string.tee_copy_val_device_label_second_imei)
            TeeValueCopyKey.VAL_DEVICE_LABEL_MEID ->
                CopyEntry.Text(R.string.tee_copy_val_device_label_meid)
            TeeValueCopyKey.VAL_BOOT_REASON_DIGEST_MISMATCH ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_digest_mismatch)
            TeeValueCopyKey.VAL_BOOT_REASON_DIGEST_MISSING ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_digest_missing)
            TeeValueCopyKey.VAL_BOOT_REASON_HASH_ZEROS ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_hash_zeros)
            TeeValueCopyKey.VAL_BOOT_REASON_KEY_ZEROS ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_key_zeros)
            TeeValueCopyKey.VAL_BOOT_REASON_FAILED ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_failed)
            TeeValueCopyKey.VAL_BOOT_REASON_UNVERIFIED ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_unverified)
            TeeValueCopyKey.VAL_BOOT_REASON_VERIFIED_UNLOCKED ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_verified_unlocked)
            TeeValueCopyKey.VAL_BOOT_REASON_PROPS_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_props_unavailable)
            TeeValueCopyKey.VAL_BOOT_REASON_STATE_ONLY ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_state_only)
            TeeValueCopyKey.VAL_BOOT_REASON_NO_ATTESTED_HASH ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_no_attested_hash)
            TeeValueCopyKey.VAL_BOOT_REASON_RUNTIME_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_runtime_unavailable)
            TeeValueCopyKey.VAL_BOOT_REASON_MATCHED ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_matched)
            TeeValueCopyKey.VAL_BOOT_REASON_ROOT_MISSING ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_root_missing)
            TeeValueCopyKey.VAL_BOOT_REASON_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_val_boot_reason_unavailable)
            TeeValueCopyKey.VAL_ISOLATED_NOT_RUN ->
                CopyEntry.Text(R.string.tee_copy_val_isolated_not_run)
            TeeValueCopyKey.VAL_ISOLATED_DIGEST_INVALID ->
                CopyEntry.Text(R.string.tee_copy_val_isolated_digest_invalid)
            TeeValueCopyKey.VAL_ISOLATED_TRUSTED_MISMATCH ->
                CopyEntry.Text(R.string.tee_copy_val_isolated_trusted_mismatch)
            TeeValueCopyKey.VAL_ISOLATED_MAIN_UNAVAILABLE_TRUSTED ->
                CopyEntry.Text(R.string.tee_copy_val_isolated_main_unavailable_trusted)
            TeeValueCopyKey.VAL_ISOLATED_MAIN_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_val_isolated_main_unavailable)
            TeeValueCopyKey.VAL_ISOLATED_PROCESS_MISMATCH ->
                CopyEntry.Text(R.string.tee_copy_val_isolated_process_mismatch)
            TeeValueCopyKey.VAL_ISOLATED_ALL_ZERO ->
                CopyEntry.Text(R.string.tee_copy_val_isolated_all_zero)
            TeeValueCopyKey.VAL_ISOLATED_TRUSTED_MATCH ->
                CopyEntry.Text(R.string.tee_copy_val_isolated_trusted_match)
            TeeValueCopyKey.VAL_ISOLATED_MATCH ->
                CopyEntry.Text(R.string.tee_copy_val_isolated_match)
            TeeValueCopyKey.VAL_RKP_META_NOT_AUTHENTICATED ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_meta_not_authenticated)
            TeeValueCopyKey.VAL_RKP_META_METADATA ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_meta_metadata)
            TeeValueCopyKey.VAL_RKP_META_NOT_DECODED ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_meta_not_decoded)
            TeeValueCopyKey.VAL_RKP_META_NOT_INCLUDED ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_meta_not_included)
            TeeValueCopyKey.VAL_RKP_META_INFORMATIONAL ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_meta_informational)
            TeeValueCopyKey.VAL_RKP_ISSUE_NO_METADATA ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_issue_no_metadata)
            TeeValueCopyKey.VAL_RKP_ISSUE_NO_GOOGLE_ROOT ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_issue_no_google_root)
            TeeValueCopyKey.VAL_RKP_ISSUE_LOCAL_SIGNATURES ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_issue_local_signatures)
            TeeValueCopyKey.VAL_RKP_ISSUE_CA_ROLES ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_issue_ca_roles)
            TeeValueCopyKey.VAL_RKP_ISSUE_NO_ISSUANCE_PROFILE ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_issue_no_issuance_profile)
            TeeValueCopyKey.VAL_RKP_ISSUE_REVOKED ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_issue_revoked)
            TeeValueCopyKey.VAL_RKP_PARSE_TOO_LARGE ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_parse_too_large)
            TeeValueCopyKey.VAL_RKP_PARSE_NOT_DER_CBOR ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_parse_not_der_cbor)
            TeeValueCopyKey.VAL_RKP_PARSE_KEY_NOT_TEXT ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_parse_key_not_text)
            TeeValueCopyKey.VAL_RKP_PARSE_KEY1_ABSENT ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_parse_key1_absent)
            TeeValueCopyKey.VAL_RKP_PARSE_KEY1_COUNT ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_parse_key1_count)
            TeeValueCopyKey.VAL_RKP_PARSE_KEY5_DEPTH ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_parse_key5_depth)
            TeeValueCopyKey.VAL_RKP_PARSE_KEY5_TRUNCATED ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_parse_key5_truncated)
            TeeValueCopyKey.VAL_RKP_PARSE_KEY4_ABSENT ->
                CopyEntry.Text(R.string.tee_copy_val_rkp_parse_key4_absent)
        }
    }

/** Counted value fragments that rely on Android's locale plural rules. */
internal fun producerValuePluralsCatalog(): AndroidCopyCatalog =
    producerBind(TeeValuePluralCopyKey.entries) { key ->
        when (key) {
            TeeValuePluralCopyKey.VAL_CRL_REVOKED_COUNT ->
                CopyEntry.Plural(R.plurals.tee_copy_val_crl_revoked_count)
            TeeValuePluralCopyKey.VAL_PACKAGE_COUNT ->
                CopyEntry.Plural(R.plurals.tee_copy_val_package_count)
            TeeValuePluralCopyKey.VAL_SIGNER_DIGEST_COUNT ->
                CopyEntry.Plural(R.plurals.tee_copy_val_signer_digest_count)
        }
    }
