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
    }
}
