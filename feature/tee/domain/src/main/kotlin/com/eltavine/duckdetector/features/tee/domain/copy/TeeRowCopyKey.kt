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
 * Row titles and signal labels shared by trust, attestation, indicators, and check rows.
 *
 * One key owns the wording of one visible label. Different surfaces that intentionally use a
 * different word (for example the "Signals" signal versus the "Indicators" row) get distinct keys.
 */
enum class TeeRowCopyKey : TeeCopyKey {
    ROW_LOCAL_CHAIN,
    ROW_MAIN_CERTIFICATE_CHAIN,
    ROW_STRONGBOX_CERTIFICATE_CHAIN,
    ROW_MAIN_CERTIFICATE_PATH,
    ROW_STRONGBOX_CERTIFICATE_PATH,
    ROW_TRUST_ROOT,
    ROW_CHAIN_LAYOUT,
    ROW_CERTIFICATE_VALIDITY,
    ROW_STRONGBOX_CERTIFICATE_VALIDITY,
    ROW_RKP,
    ROW_RKP_VERIFIED_BOOT,
    ROW_RKP_BUILD_METADATA,
    ROW_CRL,
    ROW_ROOT_FINGERPRINT,
    ROW_TIER,
    ROW_VERSIONS,
    ROW_CHALLENGE,
    ROW_VERIFIED_BOOT,
    ROW_BOOT_CONSISTENCY,
    ROW_DEVICE_IDS,
    ROW_KEY_PROPERTIES,
    ROW_USER_AUTH,
    ROW_APPLICATION,
    ROW_BOOT,
    ROW_SIGNALS,
    ROW_NATIVE,
    ROW_KEYSTORE2,
    ROW_SOTER,
    ROW_SOTER_ENVIRONMENT,
    ROW_SOTER_REPLY_INTEGRITY,
    ROW_TIMING_SIDE_CHANNEL,
    ROW_TEE_SIMULATOR_GENERATE_MODE,
    ROW_KEYMINT_RUNTIME_IDENTITY,
    ROW_KEYMINT_VINTF,
    ROW_CERT_POST_PROCESSING,
    ROW_RKP_MANUFACTURER,
    ROW_GRANT_ISOLATED_DOMAIN,
    ROW_GRANT_CALLER_BINDING,
    ROW_GRANT_ACCESS_VECTOR,
    ROW_GRANT_SELF_DOMAIN,
    ROW_OVERSIZED_CHALLENGE,
    ROW_TIMING,
    ROW_STRONGBOX,
    ROW_CHAIN_SIGNATURE,
    ROW_VERIFIED_BOOT_HASH,
    ROW_VERIFIED_BOOT_KEY,
    ROW_REVOCATION,
    ROW_COLLECTOR,
    ROW_ISSUER_PATH,
    ROW_PROVISIONING_LAYOUT,
    ROW_RKP_CONSISTENCY,
    ROW_INDICATORS,
    ROW_KEY_PAIR,
    ROW_KEY_PAIR_SIGNING,
    ROW_AES_GCM,
    ROW_LIFECYCLE,
    ROW_KEYMINT_CRYPTO,
    ROW_KEYBOX,
    ROW_KEYBOX_IMPORT,
    ROW_PURE_CERT,
    ROW_PURE_CERT_LEVEL,
    ROW_PURE_CERT_METADATA,
    ROW_METADATA_KEY,
    ROW_METADATA_SHAPE,
    ROW_LIST_ENTRIES,
    ROW_LIST_ENTRIES_BATCHED,
    ROW_LEGACY_KEYSTORE,
    ROW_LEGACY_KEYSTORE_HOOK,
    ROW_OPERATION_PATH,
    ROW_BIOMETRIC_TEE,
    ROW_BINDER_HOOK,
    ROW_BINDER_CHAIN,
    ROW_PATCH_MODE,
    ROW_UPDATE_PATH,
    ROW_UPDATE_PERSISTENCE,
    ROW_PRUNING,
    ROW_DUAL_ALGORITHM,
    ROW_ID_ATTESTATION,
    ROW_TS_LEAF_DER,
    ROW_TRICKYSTORE_IOCTL,
    ROW_TRICKYSTORE,
    ROW_IMPORTKEY_NARRATIVE,
    ROW_MODULE_HASH,
    ROW_KEY_METADATA,
    ROW_PURE_CERTIFICATE,
}
