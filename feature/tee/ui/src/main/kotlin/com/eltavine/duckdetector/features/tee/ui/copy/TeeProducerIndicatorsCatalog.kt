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
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.ui.R

/** Authored diagnostic conclusions produced by policy, supplementary, and grant indicators. */
internal fun producerIndicatorsCatalog(): AndroidCopyCatalog =
    producerBind(TeeIndicatorCopyKey.entries) { key ->
        when (key) {
            TeeIndicatorCopyKey.IND_CERT_PATH_DETAIL ->
                CopyEntry.Text(R.string.tee_copy_ind_cert_path_detail)
            TeeIndicatorCopyKey.IND_CHAIN_SIGNATURE_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_chain_signature_body)
            TeeIndicatorCopyKey.IND_CHALLENGE_MISMATCH_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_challenge_mismatch_body)
            TeeIndicatorCopyKey.IND_BOOT_HASH_MISMATCH_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_boot_hash_mismatch_body)
            TeeIndicatorCopyKey.IND_BOOT_DIGEST_EMPTY_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_boot_digest_empty_body)
            TeeIndicatorCopyKey.IND_VERIFIED_BOOT_HASH_ZERO_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_verified_boot_hash_zero_body)
            TeeIndicatorCopyKey.IND_VERIFIED_BOOT_KEY_ZERO_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_verified_boot_key_zero_body)
            TeeIndicatorCopyKey.IND_REVOCATION_SERIAL_MATCH_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_revocation_serial_match_body)
            TeeIndicatorCopyKey.IND_PROVISIONING_LAYOUT_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_provisioning_layout_body)
            TeeIndicatorCopyKey.IND_OVERSIZED_CHALLENGE_ACCEPTED_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_oversized_challenge_accepted_body)
            TeeIndicatorCopyKey.IND_REVOCATION_MASS_ABUSE_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_revocation_mass_abuse_body)
            TeeIndicatorCopyKey.IND_RKP_VERIFIED_BOOT_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_rkp_verified_boot_body)
            TeeIndicatorCopyKey.IND_SOTER_REPLY_INTEGRITY_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_reply_integrity_body)
            TeeIndicatorCopyKey.IND_VINTF_SINGLE_RUNTIME_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_vintf_single_runtime_prefix)
            TeeIndicatorCopyKey.IND_VINTF_DIVERGED_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_vintf_diverged_prefix)
            TeeIndicatorCopyKey.IND_GRANT_ISOLATED_CHAIN_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_grant_isolated_chain_prefix)
            TeeIndicatorCopyKey.IND_GRANT_ISOLATED_KEY_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_grant_isolated_key_prefix)
            TeeIndicatorCopyKey.IND_GRANT_ISOLATED_CRASH_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_grant_isolated_crash_prefix)
            TeeIndicatorCopyKey.IND_GRANT_CALLER_BINDING_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_grant_caller_binding_prefix)
            TeeIndicatorCopyKey.IND_GRANT_ACCESS_VECTOR_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_grant_access_vector_prefix)
            TeeIndicatorCopyKey.IND_GRANT_SELF_CHAIN_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_grant_self_chain_prefix)
            TeeIndicatorCopyKey.IND_GRANT_SELF_KEY_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_grant_self_key_prefix)
            TeeIndicatorCopyKey.IND_GRANT_SELF_ATTESTATION_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_grant_self_attestation_prefix)
            TeeIndicatorCopyKey.IND_KEYSTORE2_JAVA_HOOK_BODY -> CopyEntry.Text(R.string.tee_copy_ind_keystore2_java_hook_body)
            TeeIndicatorCopyKey.IND_LEGACY_LEAF_ISSUER_IDENTICAL_BODY -> CopyEntry.Text(R.string.tee_copy_ind_legacy_leaf_issuer_identical_body)
            TeeIndicatorCopyKey.IND_LEGACY_CHAIN_NO_ISSUER_BODY -> CopyEntry.Text(R.string.tee_copy_ind_legacy_chain_no_issuer_body)
            TeeIndicatorCopyKey.IND_LEGACY_HOOK_NO_LEAF_BODY -> CopyEntry.Text(R.string.tee_copy_ind_legacy_hook_no_leaf_body)
            TeeIndicatorCopyKey.IND_LEGACY_HOOK_INSTALL_FAILED_BODY -> CopyEntry.Text(R.string.tee_copy_ind_legacy_hook_install_failed_body)
            TeeIndicatorCopyKey.IND_LEGACY_LIFECYCLE_FAILED_BODY -> CopyEntry.Text(R.string.tee_copy_ind_legacy_lifecycle_failed_body)
            TeeIndicatorCopyKey.IND_LEGACY_PATH_DIVERGED_BODY -> CopyEntry.Text(R.string.tee_copy_ind_legacy_path_diverged_body)
            TeeIndicatorCopyKey.IND_LIST_ENTRIES_DIVERGED_BODY -> CopyEntry.Text(R.string.tee_copy_ind_list_entries_diverged_body)
            TeeIndicatorCopyKey.IND_LIST_ENTRIES_BATCHED_DIVERGED_BODY -> CopyEntry.Text(R.string.tee_copy_ind_list_entries_batched_diverged_body)
            TeeIndicatorCopyKey.IND_METADATA_KEY_ID_BODY -> CopyEntry.Text(R.string.tee_copy_ind_metadata_key_id_body)
            TeeIndicatorCopyKey.IND_METADATA_FIELDS_BODY -> CopyEntry.Text(R.string.tee_copy_ind_metadata_fields_body)
            TeeIndicatorCopyKey.IND_KEYBOX_MARKER_REWRITTEN_BODY -> CopyEntry.Text(R.string.tee_copy_ind_keybox_marker_rewritten_body)
            TeeIndicatorCopyKey.IND_IMPORTKEY_NARRATIVE_BODY -> CopyEntry.Text(R.string.tee_copy_ind_importkey_narrative_body)
            TeeIndicatorCopyKey.IND_MODULE_HASH_OMITTED_BODY -> CopyEntry.Text(R.string.tee_copy_ind_module_hash_omitted_body)
            TeeIndicatorCopyKey.IND_MODULE_HASH_MISMATCH_BODY -> CopyEntry.Text(R.string.tee_copy_ind_module_hash_mismatch_body)
            TeeIndicatorCopyKey.IND_MODULE_HASH_UNEXPECTED_BODY -> CopyEntry.Text(R.string.tee_copy_ind_module_hash_unexpected_body)
            TeeIndicatorCopyKey.IND_UPDATE_PERSISTENCE_STALE_BODY -> CopyEntry.Text(R.string.tee_copy_ind_update_persistence_stale_body)
            TeeIndicatorCopyKey.IND_KEY_PAIR_SIGNATURE_BODY -> CopyEntry.Text(R.string.tee_copy_ind_key_pair_signature_body)
            TeeIndicatorCopyKey.IND_AES_GCM_ROUND_TRIP_BODY -> CopyEntry.Text(R.string.tee_copy_ind_aes_gcm_round_trip_body)
            TeeIndicatorCopyKey.IND_AES_GCM_UNAUTHORIZED_PARAMS_BODY -> CopyEntry.Text(R.string.tee_copy_ind_aes_gcm_unauthorized_params_body)
            TeeIndicatorCopyKey.IND_AES_GCM_SOFTWARE_BACKED_BODY -> CopyEntry.Text(R.string.tee_copy_ind_aes_gcm_software_backed_body)
            TeeIndicatorCopyKey.IND_KEYMINT_CRYPTO_FAILED_BODY -> CopyEntry.Text(R.string.tee_copy_ind_keymint_crypto_failed_body)
            TeeIndicatorCopyKey.IND_LIFECYCLE_CONTRADICTION_BODY -> CopyEntry.Text(R.string.tee_copy_ind_lifecycle_contradiction_body)
            TeeIndicatorCopyKey.IND_PURE_CERT_KEY_OBJECT_BODY -> CopyEntry.Text(R.string.tee_copy_ind_pure_cert_key_object_body)
            TeeIndicatorCopyKey.IND_PURE_CERT_SECURITY_LEVEL_BODY -> CopyEntry.Text(R.string.tee_copy_ind_pure_cert_security_level_body)
            TeeIndicatorCopyKey.IND_BIOMETRIC_USER_AUTH_FAILED_BODY -> CopyEntry.Text(R.string.tee_copy_ind_biometric_user_auth_failed_body)
            TeeIndicatorCopyKey.IND_TS_LEAF_DER_BODY -> CopyEntry.Text(R.string.tee_copy_ind_ts_leaf_der_body)
            TeeIndicatorCopyKey.IND_NATIVE_IOCTL_GOT_HOOK_BODY -> CopyEntry.Text(R.string.tee_copy_ind_native_ioctl_got_hook_body)
            TeeIndicatorCopyKey.IND_NATIVE_IOCTL_INLINE_HOOK_BODY -> CopyEntry.Text(R.string.tee_copy_ind_native_ioctl_inline_hook_body)
            TeeIndicatorCopyKey.IND_NATIVE_IOCTL_HONEYPOT_BODY -> CopyEntry.Text(R.string.tee_copy_ind_native_ioctl_honeypot_body)
            TeeIndicatorCopyKey.IND_TRICKYSTORE_MAPPING_BODY -> CopyEntry.Text(R.string.tee_copy_ind_trickystore_mapping_body)
            TeeIndicatorCopyKey.IND_OPERATION_PATH_FAILURE_BODY -> CopyEntry.Text(R.string.tee_copy_ind_operation_path_failure_body)
            TeeIndicatorCopyKey.IND_CERT_VALIDITY_ISSUE_BODY -> CopyEntry.Text(R.string.tee_copy_ind_cert_validity_issue_body)
            TeeIndicatorCopyKey.IND_CERT_EXPIRED_LEGACY_BODY -> CopyEntry.Text(R.string.tee_copy_ind_cert_expired_legacy_body)
            TeeIndicatorCopyKey.IND_LEGACY_FACTORY_EXPIRED_TRUSTED_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_legacy_factory_expired_trusted_body)
            TeeIndicatorCopyKey.IND_LEGACY_FACTORY_STILL_TRUSTED_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_legacy_factory_still_trusted_body)
            TeeIndicatorCopyKey.IND_TIMING_SKIP_KNOWN_MODULE_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_timing_skip_known_module_body)
            TeeIndicatorCopyKey.IND_TIMING_SKIP_PRIVATE_BINDER_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_timing_skip_private_binder_body)
            TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_NO_PAIR_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_rkp_manufacturer_no_pair_body)
            TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MATCHED_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_rkp_manufacturer_matched_body)
            TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MISMATCHED_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_rkp_manufacturer_mismatched_body)
            TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_NOT_EVALUATED_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_rkp_manufacturer_not_evaluated_body)
            TeeIndicatorCopyKey.IND_RKP_MANUFACTURER_MISMATCH_NOTE_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_rkp_manufacturer_mismatch_note_body)
            TeeIndicatorCopyKey.IND_CERT_REVOKED_DETAIL ->
                CopyEntry.Text(R.string.tee_copy_ind_cert_revoked_detail)
            TeeIndicatorCopyKey.IND_SOTER_PREP_FAILED_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_prep_failed_body)
            TeeIndicatorCopyKey.IND_SOTER_CLEANUP_UNAVAILABLE_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_cleanup_unavailable_body)
            TeeIndicatorCopyKey.IND_SOTER_SUCCESS_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_success_body)
            TeeIndicatorCopyKey.IND_SOTER_ABNORMAL_ENV_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_abnormal_env_body)
            TeeIndicatorCopyKey.IND_SOTER_SERVICE_UNREACHABLE_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_service_unreachable_body)
            TeeIndicatorCopyKey.IND_SOTER_HINT_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_hint_prefix)
            TeeIndicatorCopyKey.IND_SOTER_SIGN_FAILED_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_sign_failed_body)
            TeeIndicatorCopyKey.IND_SOTER_REVIEW_AVAILABLE_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_review_available_body)
            TeeIndicatorCopyKey.IND_SOTER_REVIEW_SUFFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_review_suffix)
            TeeIndicatorCopyKey.IND_SOTER_ERROR_REVIEW_SUFFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_error_review_suffix)
            TeeIndicatorCopyKey.IND_SOTER_HINT_REVIEW_SUFFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_hint_review_suffix)
            TeeIndicatorCopyKey.IND_SOTER_PROBE_UNAVAILABLE_BODY ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_probe_unavailable_body)
            TeeIndicatorCopyKey.IND_SOTER_WITH_ERROR_SUFFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_soter_with_error_suffix)
            TeeIndicatorCopyKey.IND_CHAIN_COLLECTION_EMPTY ->
                CopyEntry.Text(R.string.tee_copy_ind_chain_collection_empty)
            TeeIndicatorCopyKey.IND_CHAIN_COLLECTION_ERROR_SUFFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_chain_collection_error_suffix)
            TeeIndicatorCopyKey.IND_CHAIN_NO_SUPPORTED_PREFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_chain_no_supported_prefix)
            TeeIndicatorCopyKey.IND_CHAIN_OBSERVATION_ONLY ->
                CopyEntry.Text(R.string.tee_copy_ind_chain_observation_only)
            TeeIndicatorCopyKey.IND_CHAIN_UNSUPPORTED_ISSUER ->
                CopyEntry.Text(R.string.tee_copy_ind_chain_unsupported_issuer)
            TeeIndicatorCopyKey.IND_CHAIN_VERIFIED ->
                CopyEntry.Text(R.string.tee_copy_ind_chain_verified)
            TeeIndicatorCopyKey.IND_CHAIN_HISTORICAL_SUFFIX ->
                CopyEntry.Text(R.string.tee_copy_ind_chain_historical_suffix)
            TeeIndicatorCopyKey.IND_CHAIN_VALIDATION_UNAVAILABLE ->
                CopyEntry.Text(R.string.tee_copy_ind_chain_validation_unavailable)
        }
    }
