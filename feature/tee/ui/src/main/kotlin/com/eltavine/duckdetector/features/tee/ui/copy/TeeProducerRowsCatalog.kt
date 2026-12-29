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
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey
import com.eltavine.duckdetector.features.tee.ui.R

/** Row titles shared by trust, attestation, supplementary, and check-row producers. */
internal fun producerRowsCatalog(): AndroidCopyCatalog =
    producerBind(TeeRowCopyKey.entries) { key ->
        when (key) {
            TeeRowCopyKey.ROW_LOCAL_CHAIN -> CopyEntry.Text(R.string.tee_copy_row_local_chain)
            TeeRowCopyKey.ROW_MAIN_CERTIFICATE_CHAIN ->
                CopyEntry.Text(R.string.tee_copy_row_main_certificate_chain)
            TeeRowCopyKey.ROW_STRONGBOX_CERTIFICATE_CHAIN ->
                CopyEntry.Text(R.string.tee_copy_row_strongbox_certificate_chain)
            TeeRowCopyKey.ROW_MAIN_CERTIFICATE_PATH ->
                CopyEntry.Text(R.string.tee_copy_row_main_certificate_path)
            TeeRowCopyKey.ROW_STRONGBOX_CERTIFICATE_PATH ->
                CopyEntry.Text(R.string.tee_copy_row_strongbox_certificate_path)
            TeeRowCopyKey.ROW_TRUST_ROOT -> CopyEntry.Text(R.string.tee_copy_row_trust_root)
            TeeRowCopyKey.ROW_CHAIN_LAYOUT -> CopyEntry.Text(R.string.tee_copy_row_chain_layout)
            TeeRowCopyKey.ROW_CERTIFICATE_VALIDITY ->
                CopyEntry.Text(R.string.tee_copy_row_certificate_validity)
            TeeRowCopyKey.ROW_STRONGBOX_CERTIFICATE_VALIDITY ->
                CopyEntry.Text(R.string.tee_copy_row_strongbox_certificate_validity)
            TeeRowCopyKey.ROW_RKP -> CopyEntry.Text(R.string.tee_copy_row_rkp)
            TeeRowCopyKey.ROW_RKP_VERIFIED_BOOT ->
                CopyEntry.Text(R.string.tee_copy_row_rkp_verified_boot)
            TeeRowCopyKey.ROW_RKP_BUILD_METADATA ->
                CopyEntry.Text(R.string.tee_copy_row_rkp_build_metadata)
            TeeRowCopyKey.ROW_CRL -> CopyEntry.Text(R.string.tee_copy_row_crl)
            TeeRowCopyKey.ROW_ROOT_FINGERPRINT ->
                CopyEntry.Text(R.string.tee_copy_row_root_fingerprint)
            TeeRowCopyKey.ROW_TIER -> CopyEntry.Text(R.string.tee_copy_row_tier)
            TeeRowCopyKey.ROW_VERSIONS -> CopyEntry.Text(R.string.tee_copy_row_versions)
            TeeRowCopyKey.ROW_CHALLENGE -> CopyEntry.Text(R.string.tee_copy_row_challenge)
            TeeRowCopyKey.ROW_VERIFIED_BOOT ->
                CopyEntry.Text(R.string.tee_copy_row_verified_boot)
            TeeRowCopyKey.ROW_BOOT_CONSISTENCY ->
                CopyEntry.Text(R.string.tee_copy_row_boot_consistency)
            TeeRowCopyKey.ROW_DEVICE_IDS -> CopyEntry.Text(R.string.tee_copy_row_device_ids)
            TeeRowCopyKey.ROW_KEY_PROPERTIES ->
                CopyEntry.Text(R.string.tee_copy_row_key_properties)
            TeeRowCopyKey.ROW_USER_AUTH -> CopyEntry.Text(R.string.tee_copy_row_user_auth)
            TeeRowCopyKey.ROW_APPLICATION -> CopyEntry.Text(R.string.tee_copy_row_application)
            TeeRowCopyKey.ROW_BOOT -> CopyEntry.Text(R.string.tee_copy_row_boot)
            TeeRowCopyKey.ROW_SIGNALS -> CopyEntry.Text(R.string.tee_copy_row_signals)
            TeeRowCopyKey.ROW_NATIVE -> CopyEntry.Text(R.string.tee_copy_row_native)
            TeeRowCopyKey.ROW_KEYSTORE2 -> CopyEntry.Text(R.string.tee_copy_row_keystore2)
            TeeRowCopyKey.ROW_SOTER -> CopyEntry.Text(R.string.tee_copy_row_soter)
            TeeRowCopyKey.ROW_SOTER_ENVIRONMENT ->
                CopyEntry.Text(R.string.tee_copy_row_soter_environment)
            TeeRowCopyKey.ROW_SOTER_REPLY_INTEGRITY ->
                CopyEntry.Text(R.string.tee_copy_row_soter_reply_integrity)
            TeeRowCopyKey.ROW_TIMING_SIDE_CHANNEL ->
                CopyEntry.Text(R.string.tee_copy_row_timing_side_channel)
            TeeRowCopyKey.ROW_TEE_SIMULATOR_GENERATE_MODE ->
                CopyEntry.Text(R.string.tee_copy_row_tee_simulator_generate_mode)
            TeeRowCopyKey.ROW_KEYMINT_RUNTIME_IDENTITY ->
                CopyEntry.Text(R.string.tee_copy_row_keymint_runtime_identity)
            TeeRowCopyKey.ROW_KEYMINT_VINTF ->
                CopyEntry.Text(R.string.tee_copy_row_keymint_vintf)
            TeeRowCopyKey.ROW_CERT_POST_PROCESSING ->
                CopyEntry.Text(R.string.tee_copy_row_cert_post_processing)
            TeeRowCopyKey.ROW_RKP_MANUFACTURER ->
                CopyEntry.Text(R.string.tee_copy_row_rkp_manufacturer)
            TeeRowCopyKey.ROW_GRANT_ISOLATED_DOMAIN ->
                CopyEntry.Text(R.string.tee_copy_row_grant_isolated_domain)
            TeeRowCopyKey.ROW_GRANT_CALLER_BINDING ->
                CopyEntry.Text(R.string.tee_copy_row_grant_caller_binding)
            TeeRowCopyKey.ROW_GRANT_ACCESS_VECTOR ->
                CopyEntry.Text(R.string.tee_copy_row_grant_access_vector)
            TeeRowCopyKey.ROW_GRANT_SELF_DOMAIN ->
                CopyEntry.Text(R.string.tee_copy_row_grant_self_domain)
            TeeRowCopyKey.ROW_OVERSIZED_CHALLENGE ->
                CopyEntry.Text(R.string.tee_copy_row_oversized_challenge)
            TeeRowCopyKey.ROW_TIMING -> CopyEntry.Text(R.string.tee_copy_row_timing)
            TeeRowCopyKey.ROW_STRONGBOX -> CopyEntry.Text(R.string.tee_copy_row_strongbox)
            TeeRowCopyKey.ROW_CHAIN_SIGNATURE ->
                CopyEntry.Text(R.string.tee_copy_row_chain_signature)
            TeeRowCopyKey.ROW_VERIFIED_BOOT_HASH ->
                CopyEntry.Text(R.string.tee_copy_row_verified_boot_hash)
            TeeRowCopyKey.ROW_VERIFIED_BOOT_KEY ->
                CopyEntry.Text(R.string.tee_copy_row_verified_boot_key)
            TeeRowCopyKey.ROW_REVOCATION -> CopyEntry.Text(R.string.tee_copy_row_revocation)
            TeeRowCopyKey.ROW_COLLECTOR -> CopyEntry.Text(R.string.tee_copy_row_collector)
            TeeRowCopyKey.ROW_ISSUER_PATH -> CopyEntry.Text(R.string.tee_copy_row_issuer_path)
            TeeRowCopyKey.ROW_PROVISIONING_LAYOUT ->
                CopyEntry.Text(R.string.tee_copy_row_provisioning_layout)
            TeeRowCopyKey.ROW_RKP_CONSISTENCY ->
                CopyEntry.Text(R.string.tee_copy_row_rkp_consistency)
            TeeRowCopyKey.ROW_INDICATORS -> CopyEntry.Text(R.string.tee_copy_row_indicators)
            TeeRowCopyKey.ROW_KEY_PAIR -> CopyEntry.Text(R.string.tee_copy_row_key_pair)
            TeeRowCopyKey.ROW_KEY_PAIR_SIGNING -> CopyEntry.Text(R.string.tee_copy_row_key_pair_signing)
            TeeRowCopyKey.ROW_AES_GCM -> CopyEntry.Text(R.string.tee_copy_row_aes_gcm)
            TeeRowCopyKey.ROW_LIFECYCLE -> CopyEntry.Text(R.string.tee_copy_row_lifecycle)
            TeeRowCopyKey.ROW_KEYMINT_CRYPTO -> CopyEntry.Text(R.string.tee_copy_row_keymint_crypto)
            TeeRowCopyKey.ROW_KEYBOX -> CopyEntry.Text(R.string.tee_copy_row_keybox)
            TeeRowCopyKey.ROW_KEYBOX_IMPORT -> CopyEntry.Text(R.string.tee_copy_row_keybox_import)
            TeeRowCopyKey.ROW_PURE_CERT -> CopyEntry.Text(R.string.tee_copy_row_pure_cert)
            TeeRowCopyKey.ROW_PURE_CERT_LEVEL -> CopyEntry.Text(R.string.tee_copy_row_pure_cert_level)
            TeeRowCopyKey.ROW_PURE_CERT_METADATA -> CopyEntry.Text(R.string.tee_copy_row_pure_cert_metadata)
            TeeRowCopyKey.ROW_METADATA_KEY -> CopyEntry.Text(R.string.tee_copy_row_metadata_key)
            TeeRowCopyKey.ROW_METADATA_SHAPE -> CopyEntry.Text(R.string.tee_copy_row_metadata_shape)
            TeeRowCopyKey.ROW_LIST_ENTRIES -> CopyEntry.Text(R.string.tee_copy_row_list_entries)
            TeeRowCopyKey.ROW_LIST_ENTRIES_BATCHED -> CopyEntry.Text(R.string.tee_copy_row_list_entries_batched)
            TeeRowCopyKey.ROW_LEGACY_KEYSTORE -> CopyEntry.Text(R.string.tee_copy_row_legacy_keystore)
            TeeRowCopyKey.ROW_LEGACY_KEYSTORE_HOOK -> CopyEntry.Text(R.string.tee_copy_row_legacy_keystore_hook)
            TeeRowCopyKey.ROW_OPERATION_PATH -> CopyEntry.Text(R.string.tee_copy_row_operation_path)
            TeeRowCopyKey.ROW_BIOMETRIC_TEE -> CopyEntry.Text(R.string.tee_copy_row_biometric_tee)
            TeeRowCopyKey.ROW_BINDER_HOOK -> CopyEntry.Text(R.string.tee_copy_row_binder_hook)
            TeeRowCopyKey.ROW_BINDER_CHAIN -> CopyEntry.Text(R.string.tee_copy_row_binder_chain)
            TeeRowCopyKey.ROW_PATCH_MODE -> CopyEntry.Text(R.string.tee_copy_row_patch_mode)
            TeeRowCopyKey.ROW_UPDATE_PATH -> CopyEntry.Text(R.string.tee_copy_row_update_path)
            TeeRowCopyKey.ROW_UPDATE_PERSISTENCE -> CopyEntry.Text(R.string.tee_copy_row_update_persistence)
            TeeRowCopyKey.ROW_PRUNING -> CopyEntry.Text(R.string.tee_copy_row_pruning)
            TeeRowCopyKey.ROW_DUAL_ALGORITHM -> CopyEntry.Text(R.string.tee_copy_row_dual_algorithm)
            TeeRowCopyKey.ROW_ID_ATTESTATION -> CopyEntry.Text(R.string.tee_copy_row_id_attestation)
            TeeRowCopyKey.ROW_TS_LEAF_DER -> CopyEntry.Text(R.string.tee_copy_row_ts_leaf_der)
            TeeRowCopyKey.ROW_TRICKYSTORE_IOCTL -> CopyEntry.Text(R.string.tee_copy_row_trickystore_ioctl)
            TeeRowCopyKey.ROW_TRICKYSTORE -> CopyEntry.Text(R.string.tee_copy_row_trickystore)
            TeeRowCopyKey.ROW_IMPORTKEY_NARRATIVE -> CopyEntry.Text(R.string.tee_copy_row_importkey_narrative)
            TeeRowCopyKey.ROW_MODULE_HASH -> CopyEntry.Text(R.string.tee_copy_row_module_hash)
            TeeRowCopyKey.ROW_KEY_METADATA -> CopyEntry.Text(R.string.tee_copy_row_key_metadata)
            TeeRowCopyKey.ROW_PURE_CERTIFICATE -> CopyEntry.Text(R.string.tee_copy_row_pure_certificate)
        }
    }
