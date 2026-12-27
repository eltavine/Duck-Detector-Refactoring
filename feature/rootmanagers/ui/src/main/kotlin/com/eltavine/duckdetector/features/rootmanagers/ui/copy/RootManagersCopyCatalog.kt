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
package com.eltavine.duckdetector.features.rootmanagers.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyKey
import com.eltavine.duckdetector.features.rootmanagers.ui.R

/** Binds every Root Managers copy key to one of the feature's own Android resources. */
val RootManagersCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(RootManagersCopyKey.entries) { key ->
    when (key) {
        RootManagersCopyKey.TITLE -> CopyEntry.Text(R.string.rootmanagers_copy_title)
        RootManagersCopyKey.SUBTITLE_PENDING -> CopyEntry.Text(R.string.rootmanagers_copy_subtitle_pending)
        RootManagersCopyKey.SUBTITLE_READY -> CopyEntry.Text(R.string.rootmanagers_copy_subtitle_ready)
        RootManagersCopyKey.VERDICT_SCANNING -> CopyEntry.Text(R.string.rootmanagers_copy_verdict_scanning)
        RootManagersCopyKey.VERDICT_FAILED -> CopyEntry.Text(R.string.rootmanagers_copy_verdict_failed)
        RootManagersCopyKey.VERDICT_CONCEALED_MANAGER -> CopyEntry.Text(R.string.rootmanagers_copy_verdict_concealed_manager)
        RootManagersCopyKey.VERDICT_MANAGER_FOUND -> CopyEntry.Text(R.string.rootmanagers_copy_verdict_manager_found)
        RootManagersCopyKey.VERDICT_WEAK_MATCH -> CopyEntry.Text(R.string.rootmanagers_copy_verdict_weak_match)
        RootManagersCopyKey.VERDICT_PERMISSION_ANCHOR -> CopyEntry.Text(R.string.rootmanagers_copy_verdict_permission_anchor)
        RootManagersCopyKey.VERDICT_ENUMERATION_UNAVAILABLE -> CopyEntry.Text(R.string.rootmanagers_copy_verdict_enumeration_unavailable)
        RootManagersCopyKey.VERDICT_PROFILES_NOT_ENUMERATED -> CopyEntry.Text(R.string.rootmanagers_copy_verdict_profiles_not_enumerated)
        RootManagersCopyKey.VERDICT_PARTIAL -> CopyEntry.Text(R.string.rootmanagers_copy_verdict_partial)
        RootManagersCopyKey.VERDICT_CLEAN -> CopyEntry.Text(R.string.rootmanagers_copy_verdict_clean)
        RootManagersCopyKey.SUMMARY_SCANNING -> CopyEntry.Text(R.string.rootmanagers_copy_summary_scanning)
        RootManagersCopyKey.SUMMARY_FAILED -> CopyEntry.Text(R.string.rootmanagers_copy_summary_failed)
        RootManagersCopyKey.SUMMARY_CONCEALED_MANAGER -> CopyEntry.Text(R.string.rootmanagers_copy_summary_concealed_manager)
        RootManagersCopyKey.SUMMARY_MATCH_NOT_ROOT -> CopyEntry.Text(R.string.rootmanagers_copy_summary_match_not_root)
        RootManagersCopyKey.SUMMARY_MANAGER_FOUND -> CopyEntry.Text(R.string.rootmanagers_copy_summary_manager_found)
        RootManagersCopyKey.SUMMARY_PERMISSION_ANCHOR -> CopyEntry.Text(R.string.rootmanagers_copy_summary_permission_anchor)
        RootManagersCopyKey.SUMMARY_PERMISSION_ANCHOR_DETAIL -> CopyEntry.Text(R.string.rootmanagers_copy_summary_permission_anchor_detail)
        RootManagersCopyKey.SUMMARY_WEAK_MATCH -> CopyEntry.Text(R.string.rootmanagers_copy_summary_weak_match)
        RootManagersCopyKey.SUMMARY_ENUMERATION_UNAVAILABLE -> CopyEntry.Text(R.string.rootmanagers_copy_summary_enumeration_unavailable)
        RootManagersCopyKey.SUMMARY_PROFILES_NOT_ENUMERATED -> CopyEntry.Text(R.string.rootmanagers_copy_summary_profiles_not_enumerated)
        RootManagersCopyKey.SUMMARY_PARTIAL -> CopyEntry.Text(R.string.rootmanagers_copy_summary_partial)
        RootManagersCopyKey.SUMMARY_CLEAN -> CopyEntry.Text(R.string.rootmanagers_copy_summary_clean)
        RootManagersCopyKey.GAP_PROFILE_NOT_OBSERVED -> CopyEntry.Text(R.string.rootmanagers_copy_gap_profile_not_observed)
        RootManagersCopyKey.GAP_CALLER_SELF_MISSING -> CopyEntry.Text(R.string.rootmanagers_copy_gap_caller_self_missing)
        RootManagersCopyKey.GAP_PACKAGE_VISIBILITY_NOT_FULL -> CopyEntry.Text(R.string.rootmanagers_copy_gap_package_visibility_not_full)
        RootManagersCopyKey.GAP_NO_SIGNING_CERTIFICATE -> CopyEntry.Text(R.string.rootmanagers_copy_gap_no_signing_certificate)
        RootManagersCopyKey.GAP_UNKNOWN_EVIDENCE -> CopyEntry.Text(R.string.rootmanagers_copy_gap_unknown_evidence)
        RootManagersCopyKey.LIST_COMMA -> CopyEntry.Text(R.string.rootmanagers_copy_list_comma)
        RootManagersCopyKey.COUNT_VALUE -> CopyEntry.Text(R.string.rootmanagers_copy_count_value)
        RootManagersCopyKey.LABEL_MATCHES -> CopyEntry.Text(R.string.rootmanagers_copy_label_matches)
        RootManagersCopyKey.LABEL_CONCEALED -> CopyEntry.Text(R.string.rootmanagers_copy_label_concealed)
        RootManagersCopyKey.LABEL_APPS_CHECKED -> CopyEntry.Text(R.string.rootmanagers_copy_label_apps_checked)
        RootManagersCopyKey.LABEL_PROFILES -> CopyEntry.Text(R.string.rootmanagers_copy_label_profiles)
        RootManagersCopyKey.VALUE_PENDING -> CopyEntry.Text(R.string.rootmanagers_copy_value_pending)
        RootManagersCopyKey.VALUE_UNAVAILABLE -> CopyEntry.Text(R.string.rootmanagers_copy_value_unavailable)
        RootManagersCopyKey.VALUE_SEARCHED -> CopyEntry.Text(R.string.rootmanagers_copy_value_searched)
        RootManagersCopyKey.VALUE_NO_PROFILES -> CopyEntry.Text(R.string.rootmanagers_copy_value_no_profiles)
        RootManagersCopyKey.VALUE_NOT_OBSERVED -> CopyEntry.Text(R.string.rootmanagers_copy_value_not_observed)
        RootManagersCopyKey.VALUE_DENIED -> CopyEntry.Text(R.string.rootmanagers_copy_value_denied)
        RootManagersCopyKey.VALUE_FULL -> CopyEntry.Text(R.string.rootmanagers_copy_value_full)
        RootManagersCopyKey.VALUE_FILTERED -> CopyEntry.Text(R.string.rootmanagers_copy_value_filtered)
        RootManagersCopyKey.VALUE_UNKNOWN -> CopyEntry.Text(R.string.rootmanagers_copy_value_unknown)
        RootManagersCopyKey.VALUE_OBSERVED -> CopyEntry.Text(R.string.rootmanagers_copy_value_observed)
        RootManagersCopyKey.VALUE_MISSING -> CopyEntry.Text(R.string.rootmanagers_copy_value_missing)
        RootManagersCopyKey.VALUE_NOT_APPLICABLE -> CopyEntry.Text(R.string.rootmanagers_copy_value_not_applicable)
        RootManagersCopyKey.VALUE_NOT_OBSERVABLE -> CopyEntry.Text(R.string.rootmanagers_copy_value_not_observable)
        RootManagersCopyKey.VALUE_DISABLED -> CopyEntry.Text(R.string.rootmanagers_copy_value_disabled)
        RootManagersCopyKey.VALUE_UNSUPPORTED_PLATFORM -> CopyEntry.Text(R.string.rootmanagers_copy_value_unsupported_platform)
        RootManagersCopyKey.VALUE_INSTALLATION_AUTHORIZATION_REQUIRED -> CopyEntry.Text(R.string.rootmanagers_copy_value_installation_authorization_required)
        RootManagersCopyKey.VALUE_RATE_LIMITED -> CopyEntry.Text(R.string.rootmanagers_copy_value_rate_limited)
        RootManagersCopyKey.VALUE_TIMED_OUT -> CopyEntry.Text(R.string.rootmanagers_copy_value_timed_out)
        RootManagersCopyKey.VALUE_INCONCLUSIVE -> CopyEntry.Text(R.string.rootmanagers_copy_value_inconclusive)
        RootManagersCopyKey.VALUE_UNEXPECTED_SUCCESS_EXPERIMENT_DISABLED -> CopyEntry.Text(R.string.rootmanagers_copy_value_unexpected_success_experiment_disabled)
        RootManagersCopyKey.VALUE_PERMISSION_OWNER_OBSERVED -> CopyEntry.Text(R.string.rootmanagers_copy_value_permission_owner_observed)
        RootManagersCopyKey.VALUE_PERMISSION_CONFLICT_NOT_OBSERVED -> CopyEntry.Text(R.string.rootmanagers_copy_value_permission_conflict_not_observed)
        RootManagersCopyKey.CONFIDENCE_HIGH -> CopyEntry.Text(R.string.rootmanagers_copy_confidence_high)
        RootManagersCopyKey.CONFIDENCE_MEDIUM -> CopyEntry.Text(R.string.rootmanagers_copy_confidence_medium)
        RootManagersCopyKey.CONFIDENCE_LOW -> CopyEntry.Text(R.string.rootmanagers_copy_confidence_low)
        RootManagersCopyKey.ANCHOR_SIGNING_CERTIFICATE -> CopyEntry.Text(R.string.rootmanagers_copy_anchor_signing_certificate)
        RootManagersCopyKey.ANCHOR_NATIVE_PAYLOAD -> CopyEntry.Text(R.string.rootmanagers_copy_anchor_native_payload)
        RootManagersCopyKey.ANCHOR_PACKAGE_NAME -> CopyEntry.Text(R.string.rootmanagers_copy_anchor_package_name)
        RootManagersCopyKey.ANCHOR_APPLICATION_CLASS -> CopyEntry.Text(R.string.rootmanagers_copy_anchor_application_class)
        RootManagersCopyKey.ANCHOR_APPLICATION_CLASS_NAME -> CopyEntry.Text(R.string.rootmanagers_copy_anchor_application_class_name)
        RootManagersCopyKey.ANCHOR_ZYGOTE_PRELOAD -> CopyEntry.Text(R.string.rootmanagers_copy_anchor_zygote_preload)
        RootManagersCopyKey.ANCHOR_LABEL -> CopyEntry.Text(R.string.rootmanagers_copy_anchor_label)
        RootManagersCopyKey.ANCHOR_LAUNCHER_CLASS -> CopyEntry.Text(R.string.rootmanagers_copy_anchor_launcher_class)
        RootManagersCopyKey.LABEL_USER -> CopyEntry.Text(R.string.rootmanagers_copy_label_user)
        RootManagersCopyKey.PROFILE_VALUE_SEARCHED -> CopyEntry.Text(R.string.rootmanagers_copy_profile_value_searched)
        RootManagersCopyKey.PROFILE_VALUE_SEARCHED_MATCHED -> CopyEntry.Text(R.string.rootmanagers_copy_profile_value_searched_matched)
        RootManagersCopyKey.ENTRY_DETAIL -> CopyEntry.Text(R.string.rootmanagers_copy_entry_detail)
        RootManagersCopyKey.ENTRY_SIGNED_WITH_KEY -> CopyEntry.Text(R.string.rootmanagers_copy_entry_signed_with_key)
        RootManagersCopyKey.ENTRY_PAYLOAD -> CopyEntry.Text(R.string.rootmanagers_copy_entry_payload)
        RootManagersCopyKey.ENTRY_ICON_HIDDEN -> CopyEntry.Text(R.string.rootmanagers_copy_entry_icon_hidden)
        RootManagersCopyKey.LABEL_ENUMERATION -> CopyEntry.Text(R.string.rootmanagers_copy_label_enumeration)
        RootManagersCopyKey.LABEL_PROFILES_SEARCHED -> CopyEntry.Text(R.string.rootmanagers_copy_label_profiles_searched)
        RootManagersCopyKey.LABEL_SIGNING_CERTIFICATES -> CopyEntry.Text(R.string.rootmanagers_copy_label_signing_certificates)
        RootManagersCopyKey.LABEL_NATIVE_PAYLOAD_DIRECTORIES -> CopyEntry.Text(R.string.rootmanagers_copy_label_native_payload_directories)
        RootManagersCopyKey.LABEL_PACKAGE_VISIBILITY -> CopyEntry.Text(R.string.rootmanagers_copy_label_package_visibility)
        RootManagersCopyKey.LABEL_LAUNCHER_SELF_CHECK -> CopyEntry.Text(R.string.rootmanagers_copy_label_launcher_self_check)
        RootManagersCopyKey.LABEL_MATCHED_APPS -> CopyEntry.Text(R.string.rootmanagers_copy_label_matched_apps)
        RootManagersCopyKey.LABEL_ISSUES -> CopyEntry.Text(R.string.rootmanagers_copy_label_issues)
        RootManagersCopyKey.VALUE_COUNT_OF_COUNT -> CopyEntry.Text(R.string.rootmanagers_copy_value_count_of_count)
        RootManagersCopyKey.VALUE_COUNT_READ_FAILED -> CopyEntry.Text(R.string.rootmanagers_copy_value_count_read_failed)
        RootManagersCopyKey.LABEL_EVIDENCE_SCOPE -> CopyEntry.Text(R.string.rootmanagers_copy_label_evidence_scope)
        RootManagersCopyKey.VALUE_EVIDENCE_PRESENCE_CONCEALED -> CopyEntry.Text(R.string.rootmanagers_copy_value_evidence_presence_concealed)
        RootManagersCopyKey.VALUE_EVIDENCE_MANAGER_PRESENCE -> CopyEntry.Text(R.string.rootmanagers_copy_value_evidence_manager_presence)
        RootManagersCopyKey.VALUE_EVIDENCE_WEAK_ANCHORS_ONLY -> CopyEntry.Text(R.string.rootmanagers_copy_value_evidence_weak_anchors_only)
        RootManagersCopyKey.VALUE_EVIDENCE_NO_CATALOG_MATCH -> CopyEntry.Text(R.string.rootmanagers_copy_value_evidence_no_catalog_match)
        RootManagersCopyKey.VALUE_EVIDENCE_COVERAGE_INCOMPLETE -> CopyEntry.Text(R.string.rootmanagers_copy_value_evidence_coverage_incomplete)
        RootManagersCopyKey.DETAIL_EVIDENCE_SCOPE -> CopyEntry.Text(R.string.rootmanagers_copy_detail_evidence_scope)
        RootManagersCopyKey.LABEL_LAUNCHER_ENUMERATION -> CopyEntry.Text(R.string.rootmanagers_copy_label_launcher_enumeration)
        RootManagersCopyKey.LABEL_INSTALLER_PERMISSION_PROBE -> CopyEntry.Text(R.string.rootmanagers_copy_label_installer_permission_probe)
        RootManagersCopyKey.DETAIL_ACCESSIBLE_PROFILES -> CopyEntry.Text(R.string.rootmanagers_copy_detail_accessible_profiles)
        RootManagersCopyKey.DETAIL_SIGNING_FINGERPRINTS -> CopyEntry.Text(R.string.rootmanagers_copy_detail_signing_fingerprints)
        RootManagersCopyKey.DETAIL_VISIBLE_PAYLOADS -> CopyEntry.Text(R.string.rootmanagers_copy_detail_visible_payloads)
        RootManagersCopyKey.LABEL_CANDIDATE_PERMISSION_OWNER -> CopyEntry.Text(R.string.rootmanagers_copy_label_candidate_permission_owner)
        RootManagersCopyKey.DETAIL_IDENTITY_UNVERIFIED -> CopyEntry.Text(R.string.rootmanagers_copy_detail_identity_unverified)
        RootManagersCopyKey.LABEL_OWNER_DIRECTORY_COORDINATES -> CopyEntry.Text(R.string.rootmanagers_copy_label_owner_directory_coordinates)
        RootManagersCopyKey.DETAIL_USER_IDS_SEARCHED -> CopyEntry.Text(R.string.rootmanagers_copy_detail_user_ids_searched)
        RootManagersCopyKey.SECTION_MATCHES -> CopyEntry.Text(R.string.root_managers_section_matches)
        RootManagersCopyKey.SECTION_PROFILES -> CopyEntry.Text(R.string.root_managers_section_profiles)
        RootManagersCopyKey.SECTION_IMPACT -> CopyEntry.Text(R.string.root_managers_section_impact)
        RootManagersCopyKey.SECTION_METHODS -> CopyEntry.Text(R.string.root_managers_section_detection_methods)
        RootManagersCopyKey.SECTION_SCAN -> CopyEntry.Text(R.string.root_managers_section_scan)
    }
}
