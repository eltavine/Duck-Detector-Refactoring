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

package com.eltavine.duckdetector.features.bootloader.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import com.eltavine.duckdetector.features.bootloader.ui.R

/** Binds every Bootloader copy key to one of the feature's own Android resources. */
val BootloaderCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(BootloaderCopyKey.entries) { key ->
    when (key) {
        BootloaderCopyKey.TITLE -> CopyEntry.Text(R.string.bootloader_copy_title)
        BootloaderCopyKey.SUBTITLE_LOADING -> CopyEntry.Text(R.string.bootloader_copy_subtitle_loading)
        BootloaderCopyKey.SUBTITLE_FAILED -> CopyEntry.Text(R.string.bootloader_copy_subtitle_failed)
        BootloaderCopyKey.SUBTITLE_READY -> CopyEntry.Text(R.string.bootloader_copy_subtitle_ready)
        BootloaderCopyKey.VERDICT_LOADING -> CopyEntry.Text(R.string.bootloader_copy_verdict_loading)
        BootloaderCopyKey.VERDICT_FAILED -> CopyEntry.Text(R.string.bootloader_copy_verdict_failed)
        BootloaderCopyKey.VERDICT_CRITICAL -> CopyEntry.Plural(R.plurals.bootloader_copy_verdict_critical)
        BootloaderCopyKey.VERDICT_DRM_REVIEW -> CopyEntry.Plural(R.plurals.bootloader_copy_verdict_drm_review)
        BootloaderCopyKey.VERDICT_BOOT_REVIEW -> CopyEntry.Plural(R.plurals.bootloader_copy_verdict_boot_review)
        BootloaderCopyKey.VERDICT_LOCKED_ATTESTED -> CopyEntry.Text(R.string.bootloader_copy_verdict_locked_attested)
        BootloaderCopyKey.VERDICT_LOCKED_BY_PROPERTIES ->
            CopyEntry.Text(R.string.bootloader_copy_verdict_locked_by_properties)

        BootloaderCopyKey.VERDICT_LOCKED_WITHOUT_PROOF ->
            CopyEntry.Text(R.string.bootloader_copy_verdict_locked_without_proof)

        BootloaderCopyKey.VERDICT_INCONCLUSIVE -> CopyEntry.Text(R.string.bootloader_copy_verdict_inconclusive)
        BootloaderCopyKey.SUMMARY_LOADING -> CopyEntry.Text(R.string.bootloader_copy_summary_loading)
        BootloaderCopyKey.SUMMARY_FAILED -> CopyEntry.Text(R.string.bootloader_copy_summary_failed)
        BootloaderCopyKey.SUMMARY_DANGER -> CopyEntry.Text(R.string.bootloader_copy_summary_danger)
        BootloaderCopyKey.SUMMARY_WARNING -> CopyEntry.Text(R.string.bootloader_copy_summary_warning)
        BootloaderCopyKey.SUMMARY_PROPERTIES_ONLY -> CopyEntry.Text(R.string.bootloader_copy_summary_properties_only)
        BootloaderCopyKey.SUMMARY_UNAVAILABLE -> CopyEntry.Text(R.string.bootloader_copy_summary_unavailable)
        BootloaderCopyKey.SUMMARY_CLEAN -> CopyEntry.Text(R.string.bootloader_copy_summary_clean)
        BootloaderCopyKey.FACT_STATE -> CopyEntry.Text(R.string.bootloader_copy_fact_state)
        BootloaderCopyKey.FACT_PROOF -> CopyEntry.Text(R.string.bootloader_copy_fact_proof)
        BootloaderCopyKey.FACT_TIER -> CopyEntry.Text(R.string.bootloader_copy_fact_tier)
        BootloaderCopyKey.FACT_TRUST -> CopyEntry.Text(R.string.bootloader_copy_fact_trust)
        BootloaderCopyKey.VALUE_PENDING -> CopyEntry.Text(R.string.bootloader_copy_value_pending)
        BootloaderCopyKey.VALUE_ERROR -> CopyEntry.Text(R.string.bootloader_copy_value_error)
        BootloaderCopyKey.STATE_VERIFIED -> CopyEntry.Text(R.string.bootloader_copy_state_verified)
        BootloaderCopyKey.STATE_CUSTOM -> CopyEntry.Text(R.string.bootloader_copy_state_custom)
        BootloaderCopyKey.STATE_UNLOCKED -> CopyEntry.Text(R.string.bootloader_copy_state_unlocked)
        BootloaderCopyKey.STATE_FAILED -> CopyEntry.Text(R.string.bootloader_copy_state_failed)
        BootloaderCopyKey.STATE_LOCKED_UNKNOWN -> CopyEntry.Text(R.string.bootloader_copy_state_locked_unknown)
        BootloaderCopyKey.STATE_UNKNOWN -> CopyEntry.Text(R.string.bootloader_copy_state_unknown)
        BootloaderCopyKey.PROOF_ATTESTATION -> CopyEntry.Text(R.string.bootloader_copy_proof_attestation)
        BootloaderCopyKey.PROOF_PROPERTIES -> CopyEntry.Text(R.string.bootloader_copy_proof_properties)
        BootloaderCopyKey.PROOF_UNAVAILABLE -> CopyEntry.Text(R.string.bootloader_copy_proof_unavailable)
        BootloaderCopyKey.VALUE_EVIDENCE_ATTESTATION ->
            CopyEntry.Text(R.string.bootloader_copy_value_evidence_attestation)

        BootloaderCopyKey.VALUE_EVIDENCE_PROPERTIES ->
            CopyEntry.Text(R.string.bootloader_copy_value_evidence_properties)

        BootloaderCopyKey.VALUE_SELF_SIGNED -> CopyEntry.Text(R.string.bootloader_copy_value_self_signed)
        BootloaderCopyKey.VALUE_LOCKED_STATE_UNKNOWN ->
            CopyEntry.Text(R.string.bootloader_copy_value_locked_state_unknown)

        BootloaderCopyKey.VALUE_TRUST_GOOGLE_RKP ->
            CopyEntry.Text(R.string.bootloader_copy_value_trust_google_rkp)

        BootloaderCopyKey.TIER_STRONGBOX -> CopyEntry.Text(R.string.bootloader_copy_tier_strongbox)
        BootloaderCopyKey.TIER_TEE -> CopyEntry.Text(R.string.bootloader_copy_tier_tee)
        BootloaderCopyKey.TIER_SOFTWARE -> CopyEntry.Text(R.string.bootloader_copy_tier_software)
        BootloaderCopyKey.TIER_NONE -> CopyEntry.Text(R.string.bootloader_copy_tier_none)
        BootloaderCopyKey.TIER_UNKNOWN -> CopyEntry.Text(R.string.bootloader_copy_tier_unknown)
        BootloaderCopyKey.TRUST_GOOGLE -> CopyEntry.Text(R.string.bootloader_copy_trust_google)
        BootloaderCopyKey.TRUST_RKP -> CopyEntry.Text(R.string.bootloader_copy_trust_rkp)
        BootloaderCopyKey.TRUST_AOSP -> CopyEntry.Text(R.string.bootloader_copy_trust_aosp)
        BootloaderCopyKey.TRUST_FACTORY -> CopyEntry.Text(R.string.bootloader_copy_trust_factory)
        BootloaderCopyKey.TRUST_UNKNOWN -> CopyEntry.Text(R.string.bootloader_copy_trust_unknown)
        BootloaderCopyKey.STATE_LOCKED_BY_PROPERTIES ->
            CopyEntry.Text(R.string.bootloader_copy_state_locked_by_properties)
        BootloaderCopyKey.ROW_BOOT_STATE -> CopyEntry.Text(R.string.bootloader_copy_row_boot_state)
        BootloaderCopyKey.ROW_EVIDENCE_SOURCE -> CopyEntry.Text(R.string.bootloader_copy_row_evidence_source)
        BootloaderCopyKey.ROW_LOCK_STATE -> CopyEntry.Text(R.string.bootloader_copy_row_lock_state)
        BootloaderCopyKey.ROW_TRUST_ROOT -> CopyEntry.Text(R.string.bootloader_copy_row_trust_root)
        BootloaderCopyKey.ROW_KEY_ATTESTATION -> CopyEntry.Text(R.string.bootloader_copy_row_key_attestation)
        BootloaderCopyKey.ROW_ATTESTATION_TIER -> CopyEntry.Text(R.string.bootloader_copy_row_attestation_tier)
        BootloaderCopyKey.ROW_CERTIFICATE_CHAIN -> CopyEntry.Text(R.string.bootloader_copy_row_certificate_chain)
        BootloaderCopyKey.ROW_ATTESTED_BOOT_STATE ->
            CopyEntry.Text(R.string.bootloader_copy_row_attested_boot_state)
        BootloaderCopyKey.ROW_ATTESTED_DEVICE_LOCKED ->
            CopyEntry.Text(R.string.bootloader_copy_row_attested_device_locked)
        BootloaderCopyKey.ROW_ATTESTED_BOOT_HASH -> CopyEntry.Text(R.string.bootloader_copy_row_attested_boot_hash)
        BootloaderCopyKey.ROW_ATTESTED_BOOT_KEY -> CopyEntry.Text(R.string.bootloader_copy_row_attested_boot_key)
        BootloaderCopyKey.ROW_ATTESTED_HASH_VS_VBMETA_DIGEST ->
            CopyEntry.Text(R.string.bootloader_copy_row_attested_hash_vs_vbmeta_digest)
        BootloaderCopyKey.ROW_VERIFIED_BOOT_COHERENCE ->
            CopyEntry.Text(R.string.bootloader_copy_row_verified_boot_coherence)
        BootloaderCopyKey.ROW_PROPERTY_SOURCE_MISMATCH ->
            CopyEntry.Text(R.string.bootloader_copy_row_property_source_mismatch)
        BootloaderCopyKey.ROW_WIDEVINE_CREDENTIAL ->
            CopyEntry.Text(R.string.bootloader_copy_row_widevine_credential)
        BootloaderCopyKey.ROW_WIDEVINE_PARITY -> CopyEntry.Text(R.string.bootloader_copy_row_widevine_parity)
        BootloaderCopyKey.ROW_STATUS -> CopyEntry.Text(R.string.bootloader_copy_row_status)
        BootloaderCopyKey.ROW_PROPERTIES_CHECKED -> CopyEntry.Text(R.string.bootloader_copy_row_properties_checked)
        BootloaderCopyKey.ROW_PROPERTIES_OBSERVED ->
            CopyEntry.Text(R.string.bootloader_copy_row_properties_observed)
        BootloaderCopyKey.ROW_NATIVE_HITS -> CopyEntry.Text(R.string.bootloader_copy_row_native_hits)
        BootloaderCopyKey.ROW_RAW_BOOT_HITS -> CopyEntry.Text(R.string.bootloader_copy_row_raw_boot_hits)
        BootloaderCopyKey.ROW_SOURCE_MISMATCHES -> CopyEntry.Text(R.string.bootloader_copy_row_source_mismatches)
        BootloaderCopyKey.ROW_CROSS_CHECKS -> CopyEntry.Text(R.string.bootloader_copy_row_cross_checks)
        BootloaderCopyKey.ROW_ATTESTATION_CHAIN -> CopyEntry.Text(R.string.bootloader_copy_row_attestation_chain)
        BootloaderCopyKey.ROW_HARDWARE_BACKED -> CopyEntry.Text(R.string.bootloader_copy_row_hardware_backed)
        BootloaderCopyKey.METHOD_CERTIFICATE_TRUST ->
            CopyEntry.Text(R.string.bootloader_copy_method_certificate_trust)
        BootloaderCopyKey.METHOD_BOOT_CONSISTENCY ->
            CopyEntry.Text(R.string.bootloader_copy_method_boot_consistency)
        BootloaderCopyKey.METHOD_PROPERTY_CATALOG ->
            CopyEntry.Text(R.string.bootloader_copy_method_property_catalog)
        BootloaderCopyKey.METHOD_REFLECTION_API -> CopyEntry.Text(R.string.bootloader_copy_method_reflection_api)
        BootloaderCopyKey.METHOD_GETPROP_SNAPSHOT ->
            CopyEntry.Text(R.string.bootloader_copy_method_getprop_snapshot)
        BootloaderCopyKey.METHOD_NATIVE_LIBC -> CopyEntry.Text(R.string.bootloader_copy_method_native_libc)
        BootloaderCopyKey.METHOD_RAW_BOOT_PARAMS -> CopyEntry.Text(R.string.bootloader_copy_method_raw_boot_params)
        BootloaderCopyKey.METHOD_SOURCE_CONSISTENCY ->
            CopyEntry.Text(R.string.bootloader_copy_method_source_consistency)
        BootloaderCopyKey.METHOD_CROSS_CHECK_RULES ->
            CopyEntry.Text(R.string.bootloader_copy_method_cross_check_rules)
        BootloaderCopyKey.VALUE_FAILED -> CopyEntry.Text(R.string.bootloader_copy_value_failed)
        BootloaderCopyKey.VALUE_INVALID -> CopyEntry.Text(R.string.bootloader_copy_value_invalid)
        BootloaderCopyKey.VALUE_VALID -> CopyEntry.Text(R.string.bootloader_copy_value_valid)
        BootloaderCopyKey.VALUE_BROKEN -> CopyEntry.Text(R.string.bootloader_copy_value_broken)
        BootloaderCopyKey.VALUE_UNAVAILABLE -> CopyEntry.Text(R.string.bootloader_copy_value_unavailable)
        BootloaderCopyKey.VALUE_NONE -> CopyEntry.Text(R.string.bootloader_copy_value_none)
        BootloaderCopyKey.VALUE_YES -> CopyEntry.Text(R.string.bootloader_copy_value_yes)
        BootloaderCopyKey.VALUE_NO -> CopyEntry.Text(R.string.bootloader_copy_value_no)
        BootloaderCopyKey.VALUE_LOCKED -> CopyEntry.Text(R.string.bootloader_copy_value_locked)
        BootloaderCopyKey.VALUE_ALIGNED -> CopyEntry.Text(R.string.bootloader_copy_value_aligned)
        BootloaderCopyKey.VALUE_NOT_COMPARED -> CopyEntry.Text(R.string.bootloader_copy_value_not_compared)
        BootloaderCopyKey.VALUE_ANOMALY -> CopyEntry.Text(R.string.bootloader_copy_value_anomaly)
        BootloaderCopyKey.VALUE_NO_CHAIN -> CopyEntry.Text(R.string.bootloader_copy_value_no_chain)
        BootloaderCopyKey.VALUE_MISMATCH -> CopyEntry.Text(R.string.bootloader_copy_value_mismatch)
        BootloaderCopyKey.VALUE_DIGEST_MISSING -> CopyEntry.Text(R.string.bootloader_copy_value_digest_missing)
        BootloaderCopyKey.VALUE_ALL_ZEROS -> CopyEntry.Text(R.string.bootloader_copy_value_all_zeros)
        BootloaderCopyKey.VALUE_FALLBACK_ONLY -> CopyEntry.Text(R.string.bootloader_copy_value_fallback_only)
        BootloaderCopyKey.VALUE_CONSISTENT -> CopyEntry.Text(R.string.bootloader_copy_value_consistent)
        BootloaderCopyKey.VALUE_PARTIAL -> CopyEntry.Text(R.string.bootloader_copy_value_partial)
        BootloaderCopyKey.VALUE_NEEDS_REVIEW -> CopyEntry.Text(R.string.bootloader_copy_value_needs_review)
        BootloaderCopyKey.SUMMARY_CATALOG_OBSERVED ->
            CopyEntry.Text(R.string.bootloader_copy_summary_catalog_observed)

        BootloaderCopyKey.SUMMARY_HITS -> CopyEntry.Text(R.string.bootloader_copy_summary_hits)
        BootloaderCopyKey.SUMMARY_MISMATCHES ->
            CopyEntry.Text(R.string.bootloader_copy_summary_mismatches)

        BootloaderCopyKey.SUMMARY_FINDINGS -> CopyEntry.Text(R.string.bootloader_copy_summary_findings)
        BootloaderCopyKey.DETAIL_STATE_VERIFIED -> CopyEntry.Text(R.string.bootloader_copy_detail_state_verified)
        BootloaderCopyKey.DETAIL_STATE_VERIFIED_PROPERTIES ->
            CopyEntry.Text(R.string.bootloader_copy_detail_state_verified_properties)
        BootloaderCopyKey.DETAIL_STATE_SELF_SIGNED ->
            CopyEntry.Text(R.string.bootloader_copy_detail_state_self_signed)
        BootloaderCopyKey.DETAIL_STATE_UNLOCKED -> CopyEntry.Text(R.string.bootloader_copy_detail_state_unlocked)
        BootloaderCopyKey.DETAIL_STATE_FAILED_VERIFICATION ->
            CopyEntry.Text(R.string.bootloader_copy_detail_state_failed_verification)
        BootloaderCopyKey.DETAIL_STATE_LOCKED_UNKNOWN ->
            CopyEntry.Text(R.string.bootloader_copy_detail_state_locked_unknown)
        BootloaderCopyKey.DETAIL_STATE_UNKNOWN -> CopyEntry.Text(R.string.bootloader_copy_detail_state_unknown)
        BootloaderCopyKey.DETAIL_EVIDENCE_ATTESTATION ->
            CopyEntry.Text(R.string.bootloader_copy_detail_evidence_attestation)
        BootloaderCopyKey.DETAIL_EVIDENCE_PROPERTIES ->
            CopyEntry.Text(R.string.bootloader_copy_detail_evidence_properties)
        BootloaderCopyKey.DETAIL_EVIDENCE_UNAVAILABLE ->
            CopyEntry.Text(R.string.bootloader_copy_detail_evidence_unavailable)
        BootloaderCopyKey.DETAIL_ATTESTED_BOOT_STATE ->
            CopyEntry.Text(R.string.bootloader_copy_detail_attested_boot_state)
        BootloaderCopyKey.DETAIL_ATTESTED_DEVICE_LOCKED ->
            CopyEntry.Text(R.string.bootloader_copy_detail_attested_device_locked)
        BootloaderCopyKey.DETAIL_ATTESTATION_UNAVAILABLE ->
            CopyEntry.Text(R.string.bootloader_copy_detail_attestation_unavailable)
        BootloaderCopyKey.DETAIL_NO_ROWS -> CopyEntry.Text(R.string.bootloader_copy_detail_no_rows)
        BootloaderCopyKey.DETAIL_METHOD_PROPERTY_CATALOG ->
            CopyEntry.Text(R.string.bootloader_copy_detail_method_property_catalog)
        BootloaderCopyKey.DETAIL_METHOD_REFLECTION_API ->
            CopyEntry.Text(R.string.bootloader_copy_detail_method_reflection_api)
        BootloaderCopyKey.DETAIL_METHOD_GETPROP_SNAPSHOT ->
            CopyEntry.Text(R.string.bootloader_copy_detail_method_getprop_snapshot)
        BootloaderCopyKey.DETAIL_METHOD_NATIVE_LIBC ->
            CopyEntry.Text(R.string.bootloader_copy_detail_method_native_libc)
        BootloaderCopyKey.DETAIL_METHOD_RAW_BOOT_PARAMS ->
            CopyEntry.Text(R.string.bootloader_copy_detail_method_raw_boot_params)
        BootloaderCopyKey.DETAIL_METHOD_SOURCE_CONSISTENCY ->
            CopyEntry.Text(R.string.bootloader_copy_detail_method_source_consistency)
        BootloaderCopyKey.DETAIL_METHOD_CROSS_CHECK_RULES ->
            CopyEntry.Text(R.string.bootloader_copy_detail_method_cross_check_rules)
        BootloaderCopyKey.IMPACT_LOADING -> CopyEntry.Text(R.string.bootloader_copy_impact_loading)
        BootloaderCopyKey.IMPACT_FAILED_FALLBACK -> CopyEntry.Text(R.string.bootloader_copy_impact_failed_fallback)
        BootloaderCopyKey.IMPACT_UNLOCKED -> CopyEntry.Text(R.string.bootloader_copy_impact_unlocked)
        BootloaderCopyKey.IMPACT_FAILED_VERIFICATION ->
            CopyEntry.Text(R.string.bootloader_copy_impact_failed_verification)
        BootloaderCopyKey.IMPACT_SELF_SIGNED -> CopyEntry.Text(R.string.bootloader_copy_impact_self_signed)
        BootloaderCopyKey.IMPACT_ATTESTATION_CONTRADICTION ->
            CopyEntry.Text(R.string.bootloader_copy_impact_attestation_contradiction)
        BootloaderCopyKey.IMPACT_SAMSUNG_FUSE_TRIPPED ->
            CopyEntry.Text(R.string.bootloader_copy_impact_samsung_fuse_tripped)
        BootloaderCopyKey.IMPACT_DEBUG_BUILD -> CopyEntry.Text(R.string.bootloader_copy_impact_debug_build)
        BootloaderCopyKey.IMPACT_PROPERTIES_ONLY -> CopyEntry.Text(R.string.bootloader_copy_impact_properties_only)
        BootloaderCopyKey.IMPACT_WIDEVINE_CREDENTIAL ->
            CopyEntry.Text(R.string.bootloader_copy_impact_widevine_credential)
        BootloaderCopyKey.IMPACT_WIDEVINE_PARITY -> CopyEntry.Text(R.string.bootloader_copy_impact_widevine_parity)
        BootloaderCopyKey.IMPACT_NO_ADVERSE_SIGNAL ->
            CopyEntry.Text(R.string.bootloader_copy_impact_no_adverse_signal)
        BootloaderCopyKey.IMPACT_CROSS_LAYER_CAUTION ->
            CopyEntry.Text(R.string.bootloader_copy_impact_cross_layer_caution)
    }
}
