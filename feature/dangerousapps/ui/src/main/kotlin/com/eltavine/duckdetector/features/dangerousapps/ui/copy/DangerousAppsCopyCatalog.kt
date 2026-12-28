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

package com.eltavine.duckdetector.features.dangerousapps.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey
import com.eltavine.duckdetector.features.dangerousapps.ui.R

/** Binds every Dangerous Apps copy key to one of the feature's own Android resources. */
val DangerousAppsCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(DangerousAppsCopyKey.entries) { key ->
    when (key) {
        DangerousAppsCopyKey.TITLE -> CopyEntry.Text(R.string.dangerousapps_copy_title)
        DangerousAppsCopyKey.SUBTITLE_TARGETS -> CopyEntry.Plural(R.plurals.dangerousapps_copy_subtitle_targets)
        DangerousAppsCopyKey.SUBTITLE_FULL -> CopyEntry.Text(R.string.dangerousapps_copy_subtitle_full)
        DangerousAppsCopyKey.SUBTITLE_FULL_VISIBLE -> CopyEntry.Text(R.string.dangerousapps_copy_subtitle_full_visible)
        DangerousAppsCopyKey.SUBTITLE_SCOPED -> CopyEntry.Text(R.string.dangerousapps_copy_subtitle_scoped)
        DangerousAppsCopyKey.SUBTITLE_SCOPED_VISIBLE -> CopyEntry.Text(R.string.dangerousapps_copy_subtitle_scoped_visible)
        DangerousAppsCopyKey.VERDICT_SCANNING -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_scanning)
        DangerousAppsCopyKey.VERDICT_INVENTORY_FAILED -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_inventory_failed)
        DangerousAppsCopyKey.VERDICT_CONCEALMENT -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_concealment)
        DangerousAppsCopyKey.VERDICT_BEHAVIOR_MISMATCH -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_behavior_mismatch)
        DangerousAppsCopyKey.VERDICT_TIMING_ANOMALY -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_timing_anomaly)
        DangerousAppsCopyKey.VERDICT_UID_DISCREPANCY -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_uid_discrepancy)
        DangerousAppsCopyKey.VERDICT_RISKY_PACKAGES -> CopyEntry.Plural(R.plurals.dangerousapps_copy_verdict_risky_packages)
        DangerousAppsCopyKey.VERDICT_THANOX -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_thanox)
        DangerousAppsCopyKey.VERDICT_SHARED_STORAGE_DENIED -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_shared_storage_denied)
        DangerousAppsCopyKey.VERDICT_LOW_PM -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_low_pm)
        DangerousAppsCopyKey.VERDICT_VISIBILITY_LIMITED -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_visibility_limited)
        DangerousAppsCopyKey.VERDICT_INVENTORY_UNAVAILABLE -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_inventory_unavailable)
        DangerousAppsCopyKey.VERDICT_BEHAVIOR_INCOMPLETE -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_behavior_incomplete)
        DangerousAppsCopyKey.VERDICT_THANOX_INCOMPLETE -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_thanox_incomplete)
        DangerousAppsCopyKey.VERDICT_INSTALLER_INCOMPLETE -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_installer_incomplete)
        DangerousAppsCopyKey.VERDICT_HISTORY_INCOMPLETE -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_history_incomplete)
        DangerousAppsCopyKey.VERDICT_HISTORY_OBSERVED -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_history_observed)
        DangerousAppsCopyKey.VERDICT_NO_RISKY -> CopyEntry.Text(R.string.dangerousapps_copy_verdict_no_risky)
        DangerousAppsCopyKey.SUMMARY_LOADING -> CopyEntry.Text(R.string.dangerousapps_copy_summary_loading)
        DangerousAppsCopyKey.SUMMARY_FAILED_FALLBACK -> CopyEntry.Text(R.string.dangerousapps_copy_summary_failed_fallback)
        DangerousAppsCopyKey.SUMMARY_HIDDEN -> CopyEntry.Plural(R.plurals.dangerousapps_copy_summary_hidden)
        DangerousAppsCopyKey.SUMMARY_INPUT_METHOD_MISMATCH -> CopyEntry.Text(R.string.dangerousapps_copy_summary_input_method_mismatch)
        DangerousAppsCopyKey.SUMMARY_BEHAVIOR_INCONSISTENT -> CopyEntry.Text(R.string.dangerousapps_copy_summary_behavior_inconsistent)
        DangerousAppsCopyKey.SUMMARY_TIMING_ANOMALY -> CopyEntry.Text(R.string.dangerousapps_copy_summary_timing_anomaly)
        DangerousAppsCopyKey.SUMMARY_UID_DISCREPANCY -> CopyEntry.Text(R.string.dangerousapps_copy_summary_uid_discrepancy)
        DangerousAppsCopyKey.SUMMARY_CATALOG_MATCH -> CopyEntry.Plural(R.plurals.dangerousapps_copy_summary_catalog_match)
        DangerousAppsCopyKey.SUMMARY_CATEGORY_COUNT -> CopyEntry.Plural(R.plurals.dangerousapps_copy_summary_category_count)
        DangerousAppsCopyKey.SUMMARY_CATALOG_MATCH_LOW_PM -> CopyEntry.Plural(R.plurals.dangerousapps_copy_summary_catalog_match_low_pm)
        DangerousAppsCopyKey.SUMMARY_THANOX_MATCHED -> CopyEntry.Text(R.string.dangerousapps_copy_summary_thanox_matched)
        DangerousAppsCopyKey.SUMMARY_SHARED_STORAGE_DENIED -> CopyEntry.Text(R.string.dangerousapps_copy_summary_shared_storage_denied)
        DangerousAppsCopyKey.SUMMARY_LOW_PM_INVENTORY -> CopyEntry.Plural(R.plurals.dangerousapps_copy_summary_low_pm_inventory)
        DangerousAppsCopyKey.SUMMARY_VISIBILITY_RESTRICTED -> CopyEntry.Text(R.string.dangerousapps_copy_summary_visibility_restricted)
        DangerousAppsCopyKey.SUMMARY_VISIBILITY_UNKNOWN_FALLBACK -> CopyEntry.Text(R.string.dangerousapps_copy_summary_visibility_unknown_fallback)
        DangerousAppsCopyKey.SUMMARY_BEHAVIOR_INCOMPLETE -> CopyEntry.Text(R.string.dangerousapps_copy_summary_behavior_incomplete)
        DangerousAppsCopyKey.SUMMARY_THANOX_INCOMPLETE -> CopyEntry.Text(R.string.dangerousapps_copy_summary_thanox_incomplete)
        DangerousAppsCopyKey.SUMMARY_INSTALLER_CONTROL_MISMATCH -> CopyEntry.Text(R.string.dangerousapps_copy_summary_installer_control_mismatch)
        DangerousAppsCopyKey.SUMMARY_INSTALLER_PARTIAL -> CopyEntry.Text(R.string.dangerousapps_copy_summary_installer_partial)
        DangerousAppsCopyKey.SUMMARY_INSTALLER_UNAVAILABLE -> CopyEntry.Text(R.string.dangerousapps_copy_summary_installer_unavailable)
        DangerousAppsCopyKey.SUMMARY_HISTORY_INCOMPLETE -> CopyEntry.Text(R.string.dangerousapps_copy_summary_history_incomplete)
        DangerousAppsCopyKey.SUMMARY_HISTORY_MATCHED -> CopyEntry.Plural(R.plurals.dangerousapps_copy_summary_history_matched)
        DangerousAppsCopyKey.SUMMARY_NO_HITS -> CopyEntry.Text(R.string.dangerousapps_copy_summary_no_hits)
        DangerousAppsCopyKey.FACT_TARGETS -> CopyEntry.Text(R.string.dangerousapps_copy_fact_targets)
        DangerousAppsCopyKey.FACT_CATEGORIES -> CopyEntry.Text(R.string.dangerousapps_copy_fact_categories)
        DangerousAppsCopyKey.FACT_RUNTIME -> CopyEntry.Text(R.string.dangerousapps_copy_fact_runtime)
        DangerousAppsCopyKey.FACT_PM -> CopyEntry.Text(R.string.dangerousapps_copy_fact_pm)
        DangerousAppsCopyKey.FACT_HITS -> CopyEntry.Text(R.string.dangerousapps_copy_fact_hits)
        DangerousAppsCopyKey.FACT_HIDDEN -> CopyEntry.Text(R.string.dangerousapps_copy_fact_hidden)
        DangerousAppsCopyKey.VALUE_PENDING -> CopyEntry.Text(R.string.dangerousapps_copy_value_pending)
        DangerousAppsCopyKey.VALUE_UNAVAILABLE -> CopyEntry.Text(R.string.dangerousapps_copy_value_unavailable)
        DangerousAppsCopyKey.VALUE_INCOMPLETE -> CopyEntry.Text(R.string.dangerousapps_copy_value_incomplete)
        DangerousAppsCopyKey.VALUE_COUNT -> CopyEntry.Text(R.string.dangerousapps_copy_value_count)
        DangerousAppsCopyKey.HEADER_RUNTIME_SIGNALS -> CopyEntry.Plural(R.plurals.dangerousapps_copy_header_runtime_signals)
        DangerousAppsCopyKey.HEADER_PM_FULL -> CopyEntry.Text(R.string.dangerousapps_copy_header_pm_full)
        DangerousAppsCopyKey.HEADER_PM_SCOPED -> CopyEntry.Text(R.string.dangerousapps_copy_header_pm_scoped)
        DangerousAppsCopyKey.HEADER_PM_WITH_COUNT -> CopyEntry.Text(R.string.dangerousapps_copy_header_pm_with_count)
        DangerousAppsCopyKey.VALUE_NONE -> CopyEntry.Text(R.string.dangerousapps_copy_value_none)
        DangerousAppsCopyKey.VALUE_NOT_REPORTED -> CopyEntry.Text(R.string.dangerousapps_copy_value_not_reported)
        DangerousAppsCopyKey.HMA_ALERT_TITLE -> CopyEntry.Text(R.string.dangerousapps_copy_hma_alert_title)
        DangerousAppsCopyKey.HMA_ALERT_SUMMARY -> CopyEntry.Text(R.string.dangerousapps_copy_hma_alert_summary)
        DangerousAppsCopyKey.VISIBILITY_FULL -> CopyEntry.Text(R.string.dangerousapps_copy_visibility_full)
        DangerousAppsCopyKey.VISIBILITY_RESTRICTED -> CopyEntry.Text(R.string.dangerousapps_copy_visibility_restricted)
        DangerousAppsCopyKey.VISIBILITY_UNKNOWN -> CopyEntry.Text(R.string.dangerousapps_copy_visibility_unknown)
        DangerousAppsCopyKey.CONTEXT_SCAN -> CopyEntry.Text(R.string.dangerousapps_copy_context_scan)
        DangerousAppsCopyKey.CONTEXT_FAILED -> CopyEntry.Text(R.string.dangerousapps_copy_context_failed)
        DangerousAppsCopyKey.CONTEXT_INVENTORY -> CopyEntry.Text(R.string.dangerousapps_copy_context_inventory)
        DangerousAppsCopyKey.CONTEXT_INVENTORY_PACKAGES -> CopyEntry.Plural(R.plurals.dangerousapps_copy_context_inventory_packages)
        DangerousAppsCopyKey.CONTEXT_PACKAGE_MANAGER -> CopyEntry.Text(R.string.dangerousapps_copy_context_package_manager)
        DangerousAppsCopyKey.CONTEXT_VISIBLE_PACKAGES -> CopyEntry.Text(R.string.dangerousapps_copy_context_visible_packages)
        DangerousAppsCopyKey.CONTEXT_CATEGORIES -> CopyEntry.Text(R.string.dangerousapps_copy_context_categories)
        DangerousAppsCopyKey.CONTEXT_PROBE_FAMILIES -> CopyEntry.Text(R.string.dangerousapps_copy_context_probe_families)
        DangerousAppsCopyKey.CONTEXT_SHARED_STORAGE_BASELINE -> CopyEntry.Text(R.string.dangerousapps_copy_context_shared_storage_baseline)
        DangerousAppsCopyKey.CONTEXT_SHARED_STORAGE_ACCESS_DENIED -> CopyEntry.Text(R.string.dangerousapps_copy_context_shared_storage_access_denied)
        DangerousAppsCopyKey.CONTEXT_SHARED_STORAGE_DETAIL -> CopyEntry.Text(R.string.dangerousapps_copy_context_shared_storage_detail)
        DangerousAppsCopyKey.CONTEXT_SCAN_ISSUES -> CopyEntry.Text(R.string.dangerousapps_copy_context_scan_issues)
        DangerousAppsCopyKey.LIST_JOIN_TWO -> CopyEntry.Text(R.string.dangerousapps_copy_list_join_two)
        DangerousAppsCopyKey.LIST_PLUS -> CopyEntry.Text(R.string.dangerousapps_copy_list_plus)
        DangerousAppsCopyKey.IMPACT_LABEL -> CopyEntry.Text(R.string.dangerousapps_copy_impact_label)
        DangerousAppsCopyKey.IMPACT_VALUE_INCOMPLETE -> CopyEntry.Text(R.string.dangerousapps_copy_impact_value_incomplete)
        DangerousAppsCopyKey.IMPACT_VALUE_PACKAGE_VISIBILITY_MISMATCH -> CopyEntry.Text(R.string.dangerousapps_copy_impact_value_package_visibility_mismatch)
        DangerousAppsCopyKey.IMPACT_VALUE_BEHAVIOR_EVIDENCE -> CopyEntry.Text(R.string.dangerousapps_copy_impact_value_behavior_evidence)
        DangerousAppsCopyKey.IMPACT_VALUE_EXPERIMENTAL_UID -> CopyEntry.Text(R.string.dangerousapps_copy_impact_value_experimental_uid)
        DangerousAppsCopyKey.IMPACT_VALUE_CATALOG_PRESENCE -> CopyEntry.Text(R.string.dangerousapps_copy_impact_value_catalog_presence)
        DangerousAppsCopyKey.IMPACT_VALUE_RUNTIME_SERVICE_PRESENCE -> CopyEntry.Text(R.string.dangerousapps_copy_impact_value_runtime_service_presence)
        DangerousAppsCopyKey.IMPACT_VALUE_AVAILABLE_ONLY -> CopyEntry.Text(R.string.dangerousapps_copy_impact_value_available_only)
        DangerousAppsCopyKey.IMPACT_DETAIL -> CopyEntry.Text(R.string.dangerousapps_copy_impact_detail)
        DangerousAppsCopyKey.METHOD_PACKAGE_BEHAVIOR_PROBES -> CopyEntry.Text(R.string.dangerousapps_copy_method_package_behavior_probes)
        DangerousAppsCopyKey.METHOD_HITS -> CopyEntry.Plural(R.plurals.dangerousapps_copy_method_hits)
        DangerousAppsCopyKey.METHOD_PROBE_DETAIL -> CopyEntry.Text(R.string.dangerousapps_copy_method_probe_detail)
        DangerousAppsCopyKey.METHOD_THANOX_IPC -> CopyEntry.Text(R.string.dangerousapps_copy_method_thanox_ipc)
        DangerousAppsCopyKey.THANOX_NOT_COLLECTED -> CopyEntry.Text(R.string.dangerousapps_copy_thanox_not_collected)
        DangerousAppsCopyKey.THANOX_NOT_OBSERVED -> CopyEntry.Text(R.string.dangerousapps_copy_thanox_not_observed)
        DangerousAppsCopyKey.THANOX_MATCHED -> CopyEntry.Text(R.string.dangerousapps_copy_thanox_matched)
        DangerousAppsCopyKey.THANOX_INCONCLUSIVE -> CopyEntry.Text(R.string.dangerousapps_copy_thanox_inconclusive)
        DangerousAppsCopyKey.THANOX_DETAIL_NOT_COLLECTED -> CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_not_collected)
        DangerousAppsCopyKey.THANOX_DETAIL_NOT_OBSERVED -> CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_not_observed)
        DangerousAppsCopyKey.THANOX_DETAIL_MATCHED -> CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_matched)
        DangerousAppsCopyKey.THANOX_DETAIL_UNAVAILABLE -> CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_unavailable)
        DangerousAppsCopyKey.THANOX_DETAIL_INCONCLUSIVE -> CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_inconclusive)
        DangerousAppsCopyKey.THANOX_RETURNED_INTERFACE -> CopyEntry.Text(R.string.dangerousapps_copy_thanox_returned_interface)
        DangerousAppsCopyKey.INSTALLER_AVAILABLE -> CopyEntry.Text(R.string.dangerousapps_copy_installer_available)
        DangerousAppsCopyKey.INSTALLER_PARTIAL -> CopyEntry.Text(R.string.dangerousapps_copy_installer_partial)
        DangerousAppsCopyKey.INSTALLER_CONTROL_MISMATCH -> CopyEntry.Text(R.string.dangerousapps_copy_installer_control_mismatch)
        DangerousAppsCopyKey.INSTALLER_UNSUPPORTED -> CopyEntry.Text(R.string.dangerousapps_copy_installer_unsupported)
        DangerousAppsCopyKey.INSTALLER_DETAIL_AVAILABLE -> CopyEntry.Text(R.string.dangerousapps_copy_installer_detail_available)
        DangerousAppsCopyKey.INSTALLER_DETAIL_PARTIAL -> CopyEntry.Text(R.string.dangerousapps_copy_installer_detail_partial)
        DangerousAppsCopyKey.INSTALLER_DETAIL_CONTROL_MISMATCH -> CopyEntry.Text(R.string.dangerousapps_copy_installer_detail_control_mismatch)
        DangerousAppsCopyKey.INSTALLER_DETAIL_UNAVAILABLE -> CopyEntry.Text(R.string.dangerousapps_copy_installer_detail_unavailable)
        DangerousAppsCopyKey.INSTALLER_DETAIL_UNSUPPORTED -> CopyEntry.Text(R.string.dangerousapps_copy_installer_detail_unsupported)
        DangerousAppsCopyKey.DETAIL_PACKAGES -> CopyEntry.Text(R.string.dangerousapps_copy_detail_packages)
        DangerousAppsCopyKey.DETAIL_UIDS -> CopyEntry.Text(R.string.dangerousapps_copy_detail_uids)
        DangerousAppsCopyKey.METHOD_KIND_PACKAGE_MANAGER -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_package_manager)
        DangerousAppsCopyKey.METHOD_KIND_CREATE_PACKAGE_CONTEXT_ZIP -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_create_package_context_zip)
        DangerousAppsCopyKey.METHOD_KIND_OPEN_APK_FD -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_open_apk_fd)
        DangerousAppsCopyKey.METHOD_KIND_DIRECTORY_LISTING -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_directory_listing)
        DangerousAppsCopyKey.METHOD_KIND_ZWC_BYPASS -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_zwc_bypass)
        DangerousAppsCopyKey.METHOD_KIND_IGNORABLE_CODEPOINT_BYPASS -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_ignorable_codepoint_bypass)
        DangerousAppsCopyKey.METHOD_KIND_FUSE_STAT -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_fuse_stat)
        DangerousAppsCopyKey.METHOD_KIND_NATIVE_DATA_STAT -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_native_data_stat)
        DangerousAppsCopyKey.METHOD_KIND_SPECIAL_PATH -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_special_path)
        DangerousAppsCopyKey.METHOD_KIND_SCENE_LOOPBACK -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_scene_loopback)
        DangerousAppsCopyKey.METHOD_KIND_SCENE_DEBUGFS_CONTEXT -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_scene_debugfs_context)
        DangerousAppsCopyKey.METHOD_KIND_THANOX_IPC -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_thanox_ipc)
        DangerousAppsCopyKey.METHOD_KIND_ACCESSIBILITY_SERVICE -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_accessibility_service)
        DangerousAppsCopyKey.METHOD_KIND_SCENE_BROADCAST -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_scene_broadcast)
        DangerousAppsCopyKey.METHOD_KIND_PACKAGE_INSTALLER_SESSION -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_package_installer_session)
        DangerousAppsCopyKey.METHOD_KIND_BROADCAST_CROSS_USER -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_broadcast_cross_user)
        DangerousAppsCopyKey.METHOD_KIND_BROADCAST_RESULT_COMPLETION -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_broadcast_result_completion)
        DangerousAppsCopyKey.METHOD_KIND_BROADCAST_RESULT_TO -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_broadcast_result_to)
        DangerousAppsCopyKey.METHOD_KIND_PACKAGE_INFO_EXCEPTION -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_package_info_exception)
        DangerousAppsCopyKey.METHOD_KIND_APPLICATION_INFO_EXCEPTION -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_application_info_exception)
        DangerousAppsCopyKey.METHOD_KIND_INPUT_METHOD_VISIBILITY -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_input_method_visibility)
        DangerousAppsCopyKey.METHOD_KIND_UID_TASK_VISIBILITY -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_uid_task_visibility)
        DangerousAppsCopyKey.METHOD_KIND_SECCOMP_UID_FILTER -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_seccomp_uid_filter)
        DangerousAppsCopyKey.METHOD_KIND_UID_PERMISSION_VISIBILITY -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_uid_permission_visibility)
        DangerousAppsCopyKey.METHOD_KIND_ABSENT_PACKAGE_CONTROL -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_absent_package_control)
        DangerousAppsCopyKey.METHOD_KIND_SERVICE_STACK -> CopyEntry.Text(R.string.dangerousapps_copy_method_kind_service_stack)
        DangerousAppsCopyKey.HMA_STATE_CONSISTENT -> CopyEntry.Text(R.string.dangerousapps_copy_hma_state_consistent)
        DangerousAppsCopyKey.HMA_STATE_INCONSISTENT -> CopyEntry.Text(R.string.dangerousapps_copy_hma_state_inconsistent)
        DangerousAppsCopyKey.HMA_STATE_TIMING_ANOMALY -> CopyEntry.Text(R.string.dangerousapps_copy_hma_state_timing_anomaly)
        DangerousAppsCopyKey.HMA_STATE_INCONCLUSIVE -> CopyEntry.Text(R.string.dangerousapps_copy_hma_state_inconclusive)
        DangerousAppsCopyKey.HMA_STATE_UNAVAILABLE -> CopyEntry.Text(R.string.dangerousapps_copy_hma_state_unavailable)
        DangerousAppsCopyKey.HMA_STATE_UNSUPPORTED -> CopyEntry.Text(R.string.dangerousapps_copy_hma_state_unsupported)
        DangerousAppsCopyKey.HMA_STATE_PERMISSION_LIMITED -> CopyEntry.Text(R.string.dangerousapps_copy_hma_state_permission_limited)
        DangerousAppsCopyKey.HMA_STATE_PARTIAL -> CopyEntry.Text(R.string.dangerousapps_copy_hma_state_partial)
        DangerousAppsCopyKey.HMA_STATE_EXPERIMENTAL_ANOMALY -> CopyEntry.Text(R.string.dangerousapps_copy_hma_state_experimental_anomaly)
        DangerousAppsCopyKey.CATEGORY_HOOK_FRAMEWORK -> CopyEntry.Text(R.string.dangerousapps_copy_category_hook_framework)
        DangerousAppsCopyKey.CATEGORY_APP_HIDE_TOOL -> CopyEntry.Text(R.string.dangerousapps_copy_category_app_hide_tool)
        DangerousAppsCopyKey.CATEGORY_ROOT_TOOL -> CopyEntry.Text(R.string.dangerousapps_copy_category_root_tool)
        DangerousAppsCopyKey.CATEGORY_LOCATION_SPOOF -> CopyEntry.Text(R.string.dangerousapps_copy_category_location_spoof)
        DangerousAppsCopyKey.CATEGORY_MOD_TOOL -> CopyEntry.Text(R.string.dangerousapps_copy_category_mod_tool)
        DangerousAppsCopyKey.CATEGORY_CHAT_HOOK -> CopyEntry.Text(R.string.dangerousapps_copy_category_chat_hook)
        DangerousAppsCopyKey.CATEGORY_SYSTEM_MODIFICATION -> CopyEntry.Text(R.string.dangerousapps_copy_category_system_modification)
        DangerousAppsCopyKey.CATEGORY_DEVICE_ID_MODIFICATION -> CopyEntry.Text(R.string.dangerousapps_copy_category_device_id_modification)
        DangerousAppsCopyKey.CATEGORY_PRIVACY_BYPASS -> CopyEntry.Text(R.string.dangerousapps_copy_category_privacy_bypass)
        DangerousAppsCopyKey.CATEGORY_BACKGROUND_CONTROL -> CopyEntry.Text(R.string.dangerousapps_copy_category_background_control)
        DangerousAppsCopyKey.CATEGORY_TERMINAL_DEV -> CopyEntry.Text(R.string.dangerousapps_copy_category_terminal_dev)
        DangerousAppsCopyKey.CATEGORY_MISC -> CopyEntry.Text(R.string.dangerousapps_copy_category_misc)
        DangerousAppsCopyKey.HISTORY_NOT_COLLECTED -> CopyEntry.Text(R.string.dangerousapps_copy_history_not_collected)
        DangerousAppsCopyKey.HISTORY_PERMISSION_DENIED -> CopyEntry.Text(R.string.dangerousapps_copy_history_permission_denied)
        DangerousAppsCopyKey.HISTORY_UNAVAILABLE -> CopyEntry.Text(R.string.dangerousapps_copy_history_unavailable)
        DangerousAppsCopyKey.HISTORY_INVALID_RESPONSE -> CopyEntry.Text(R.string.dangerousapps_copy_history_invalid_response)
        DangerousAppsCopyKey.HISTORY_AVAILABLE_SEQUENCE -> CopyEntry.Plural(R.plurals.dangerousapps_copy_history_available_sequence)
        DangerousAppsCopyKey.HISTORY_AVAILABLE_NO_SEQUENCE -> CopyEntry.Plural(R.plurals.dangerousapps_copy_history_available_no_sequence)
        DangerousAppsCopyKey.DIALOG_TITLE -> CopyEntry.Text(R.string.dangerousapps_copy_dialog_title)
        DangerousAppsCopyKey.DIALOG_SUMMARY -> CopyEntry.Text(R.string.dangerousapps_copy_dialog_summary)
        DangerousAppsCopyKey.DIALOG_CLOSE -> CopyEntry.Text(R.string.dangerousapps_copy_dialog_close)
        DangerousAppsCopyKey.DIALOG_OVERVIEW -> CopyEntry.Text(R.string.dangerousapps_copy_dialog_overview)
        DangerousAppsCopyKey.ACTION_VIEW_TARGETS -> CopyEntry.Text(R.string.dangerousapps_copy_action_view_targets)
        DangerousAppsCopyKey.SECTION_PACKAGES -> CopyEntry.Text(R.string.dangerousapps_copy_section_packages)
        DangerousAppsCopyKey.SECTION_HISTORY -> CopyEntry.Text(R.string.dangerousapps_copy_section_history)
        DangerousAppsCopyKey.SECTION_IMPACT -> CopyEntry.Text(R.string.dangerousapps_copy_section_impact)
        DangerousAppsCopyKey.SECTION_METHODS -> CopyEntry.Text(R.string.dangerousapps_copy_section_methods)
        DangerousAppsCopyKey.SECTION_SCAN -> CopyEntry.Text(R.string.dangerousapps_copy_section_scan)
        DangerousAppsCopyKey.NO_PACKAGE_HITS -> CopyEntry.Text(R.string.dangerousapps_copy_no_package_hits)
        DangerousAppsCopyKey.ISSUE_SCAN_FAILED -> CopyEntry.Text(R.string.dangerousapps_copy_issue_scan_failed)
        DangerousAppsCopyKey.ISSUE_VISIBILITY_RESTRICTED ->
            CopyEntry.Text(R.string.dangerousapps_copy_issue_visibility_restricted)
        DangerousAppsCopyKey.ISSUE_LOW_VISIBLE_INVENTORY ->
            CopyEntry.Text(R.string.dangerousapps_copy_issue_low_visible_inventory)
        DangerousAppsCopyKey.ISSUE_SHARED_STORAGE_DENIED ->
            CopyEntry.Text(R.string.dangerousapps_copy_issue_shared_storage_denied)
        DangerousAppsCopyKey.ISSUE_NATIVE_STAT_UNAVAILABLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_issue_native_stat_unavailable)
        DangerousAppsCopyKey.ISSUE_INVENTORY_SELF_ABSENT ->
            CopyEntry.Text(R.string.dangerousapps_copy_issue_inventory_self_absent)
        DangerousAppsCopyKey.ISSUE_PACKAGE_MANAGER_UNAVAILABLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_issue_package_manager_unavailable)
        DangerousAppsCopyKey.THANOX_DETAIL_SERVICE_UNAVAILABLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_service_unavailable)
        DangerousAppsCopyKey.THANOX_DETAIL_SERVICE_QUERY_FAILED ->
            CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_service_query_failed)
        DangerousAppsCopyKey.THANOX_DETAIL_TRANSACTION_NOT_HANDLED ->
            CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_transaction_not_handled)
        DangerousAppsCopyKey.THANOX_DETAIL_EMPTY_REPLY ->
            CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_empty_reply)
        DangerousAppsCopyKey.THANOX_DETAIL_NO_SERVER_BINDER ->
            CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_no_server_binder)
        DangerousAppsCopyKey.THANOX_DETAIL_INTERFACE_MISMATCH ->
            CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_interface_mismatch)
        DangerousAppsCopyKey.THANOX_DETAIL_IPC_DENIED ->
            CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_ipc_denied)
        DangerousAppsCopyKey.THANOX_DETAIL_IPC_UNAVAILABLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_ipc_unavailable)
        DangerousAppsCopyKey.THANOX_DETAIL_MALFORMED_REPLY ->
            CopyEntry.Text(R.string.dangerousapps_copy_thanox_detail_malformed_reply)
        DangerousAppsCopyKey.HMA_BOOLEAN_TRUE -> CopyEntry.Text(R.string.dangerousapps_copy_hma_boolean_true)
        DangerousAppsCopyKey.HMA_BOOLEAN_FALSE -> CopyEntry.Text(R.string.dangerousapps_copy_hma_boolean_false)
        DangerousAppsCopyKey.HMA_VALUE_NOT_COLLECTED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_value_not_collected)
        DangerousAppsCopyKey.HMA_VALUE_NONE -> CopyEntry.Text(R.string.dangerousapps_copy_hma_value_none)
        DangerousAppsCopyKey.HMA_CALL_OUTCOME_SECURITY_EXCEPTION ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_call_outcome_security_exception)
        DangerousAppsCopyKey.HMA_CALL_OUTCOME_RETURNED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_call_outcome_returned)
        DangerousAppsCopyKey.HMA_CALL_OUTCOME_NAME_NOT_FOUND ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_call_outcome_name_not_found)
        DangerousAppsCopyKey.HMA_CALL_OUTCOME_FAILED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_call_outcome_failed)
        DangerousAppsCopyKey.HMA_CALL_OUTCOME_UNAVAILABLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_call_outcome_unavailable)
        DangerousAppsCopyKey.HMA_BEHAVIOR_UNSUPPORTED_API ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_behavior_unsupported_api)
        DangerousAppsCopyKey.HMA_BEHAVIOR_TARGET_SCOPE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_behavior_target_scope)
        DangerousAppsCopyKey.HMA_BEHAVIOR_APPENDED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_behavior_appended)
        DangerousAppsCopyKey.HMA_PROBE_CALLER_OUTSIDE_RANGE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_probe_caller_outside_range)
        DangerousAppsCopyKey.HMA_PROBE_NATIVE_SECCOMP_UNAVAILABLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_probe_native_seccomp_unavailable)
        DangerousAppsCopyKey.HMA_PROBE_UID_TASK_VISIBILITY_PERMISSION ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_probe_uid_task_visibility_permission)
        DangerousAppsCopyKey.HMA_PROBE_UID_TASK_NATIVE_STATUS ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_probe_uid_task_native_status)
        DangerousAppsCopyKey.HMA_PROBE_UID_PERMISSION_VISIBILITY ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_probe_uid_permission_visibility)
        DangerousAppsCopyKey.HMA_PROBE_ANDROID17_PERMISSION_DISABLED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_probe_android17_permission_disabled)
        DangerousAppsCopyKey.HMA_PROBE_PERMISSION_SEMANTICS_REQUIRED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_probe_permission_semantics_required)
        DangerousAppsCopyKey.HMA_PROBE_UID_PERMISSION_UNAVAILABLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_probe_uid_permission_unavailable)
        DangerousAppsCopyKey.HMA_BROADCAST_INITIAL_FAILURE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_broadcast_initial_failure)
        DangerousAppsCopyKey.HMA_BROADCAST_COMPLETION ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_broadcast_completion)
        DangerousAppsCopyKey.HMA_BROADCAST_MISMATCH ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_broadcast_mismatch)
        DangerousAppsCopyKey.HMA_IME_RESTRICTED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_restricted)
        DangerousAppsCopyKey.HMA_IME_VISIBILITY_UNKNOWN ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_visibility_unknown)
        DangerousAppsCopyKey.HMA_IME_NOT_COLLECTED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_not_collected)
        DangerousAppsCopyKey.HMA_IME_COMPARISON_UNAVAILABLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_comparison_unavailable)
        DangerousAppsCopyKey.HMA_IME_NO_SELECTION ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_no_selection)
        DangerousAppsCopyKey.HMA_IME_REGISTRY_NOT_COLLECTED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_registry_not_collected)
        DangerousAppsCopyKey.HMA_IME_SELECTED_NOT_REGISTERED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_selected_not_registered)
        DangerousAppsCopyKey.HMA_IME_REGISTERED_AND_VISIBLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_registered_and_visible)
        DangerousAppsCopyKey.HMA_IME_QUERY_DENIED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_query_denied)
        DangerousAppsCopyKey.HMA_IME_QUERY_INCOMPLETE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_query_incomplete)
        DangerousAppsCopyKey.HMA_IME_CHANGED_OR_UNCONFIRMED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_changed_or_unconfirmed)
        DangerousAppsCopyKey.HMA_IME_RECHECK_NOT_COLLECTED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_recheck_not_collected)
        DangerousAppsCopyKey.HMA_IME_PACKAGE_NO_LONGER_REGISTERED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_package_no_longer_registered)
        DangerousAppsCopyKey.HMA_IME_REMAINS_REGISTERED_MISSING_PACKAGE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_ime_remains_registered_missing_package)
        DangerousAppsCopyKey.HMA_UID_VISIBILITY_DETAIL ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_uid_visibility_detail)
        DangerousAppsCopyKey.HMA_UID_PERMISSION_DETAIL ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_uid_permission_detail)
        DangerousAppsCopyKey.HMA_UID_PERMISSION_FINDING ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_uid_permission_finding)
        DangerousAppsCopyKey.HMA_UID_CORRELATION_DETAIL ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_uid_correlation_detail)
        DangerousAppsCopyKey.HMA_SECCOMP_CLAIM_UNVERIFIED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_claim_unverified)
        DangerousAppsCopyKey.HMA_SECCOMP_NO_SUPPRESSION ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_no_suppression)
        DangerousAppsCopyKey.HMA_SECCOMP_FOREIGN_LISTENER ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_foreign_listener)
        DangerousAppsCopyKey.HMA_SECCOMP_FOREIGN_LISTENER_OLD_KERNEL ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_foreign_listener_old_kernel)
        DangerousAppsCopyKey.HMA_SECCOMP_SUPPRESSED_QUERIES ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_suppressed_queries)
        DangerousAppsCopyKey.HMA_SECCOMP_TRAPPED_QUERY ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_trapped_query)
        DangerousAppsCopyKey.HMA_SECCOMP_TRAPPED_INSTALL ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_trapped_install)
        DangerousAppsCopyKey.HMA_SECCOMP_UNSUPPORTED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_unsupported)
        DangerousAppsCopyKey.HMA_SECCOMP_RESTRICTED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_restricted)
        DangerousAppsCopyKey.HMA_SECCOMP_FAILED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_failed)
        DangerousAppsCopyKey.HMA_SECCOMP_INCOMPLETE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_incomplete)
        DangerousAppsCopyKey.HMA_SECCOMP_PHASE_INSTALL_RETURNED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_phase_install_returned)
        DangerousAppsCopyKey.HMA_SECCOMP_PHASE_INSTALL_REFUSED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_phase_install_refused)
        DangerousAppsCopyKey.HMA_SECCOMP_PHASE_CHILD_ENDED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_phase_child_ended)
        DangerousAppsCopyKey.HMA_SECCOMP_PHASE_QUERY_INCOMPLETE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_phase_query_incomplete)
        DangerousAppsCopyKey.HMA_SECCOMP_QUERY_COMPLETED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_query_completed)
        DangerousAppsCopyKey.HMA_SECCOMP_QUERY_TRAPPED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_query_trapped)
        DangerousAppsCopyKey.HMA_SECCOMP_QUERY_SIGNALED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_query_signaled)
        DangerousAppsCopyKey.HMA_SECCOMP_QUERY_TIMEOUT ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_query_timeout)
        DangerousAppsCopyKey.HMA_SECCOMP_QUERY_FAILURE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_query_failure)
        DangerousAppsCopyKey.HMA_SECCOMP_QUERY_NOT_RUN ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_query_not_run)
        DangerousAppsCopyKey.HMA_SECCOMP_QUERY_UNKNOWN ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_seccomp_query_unknown)
        DangerousAppsCopyKey.HMA_BEHAVIOR_PACKAGE_CONTROL_BUSY ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_behavior_package_control_busy)
        DangerousAppsCopyKey.HMA_BEHAVIOR_PACKAGE_CONTROL_DEADLINE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_behavior_package_control_deadline)
        DangerousAppsCopyKey.HMA_CONTROL_STRICT_MODE_NOT_APPLICABLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_control_strict_mode_not_applicable)
        DangerousAppsCopyKey.HMA_CONTROL_STRICT_MODE_NO_ELIGIBLE ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_control_strict_mode_no_eligible)
        DangerousAppsCopyKey.HMA_CONTROL_STRICT_MODE_OBSERVED ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_control_strict_mode_observed)
        DangerousAppsCopyKey.HMA_CONTROL_PACKAGE_REPLIES ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_control_package_replies)
        DangerousAppsCopyKey.HMA_EXCEPTION_CONTROL_OUTCOMES ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_exception_control_outcomes)
        DangerousAppsCopyKey.HMA_EXCEPTION_MISMATCH ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_exception_mismatch)
        DangerousAppsCopyKey.HMA_EXCEPTION_OUTCOME_COUNT ->
            CopyEntry.Text(R.string.dangerousapps_copy_hma_exception_outcome_count)
        DangerousAppsCopyKey.OPLUS_MATCH -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_match)
        DangerousAppsCopyKey.OPLUS_INCOMPLETE_VERDICT -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_incomplete_verdict)
        DangerousAppsCopyKey.OPLUS_RECORD_DETAIL -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_record_detail)
        DangerousAppsCopyKey.OPLUS_DIFFERENCE_DETAIL -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_difference_detail)
        DangerousAppsCopyKey.OPLUS_INCOMPLETE_DETAIL -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_incomplete_detail)
        DangerousAppsCopyKey.METHOD_OPLUS_DEBUG_PACKAGE -> CopyEntry.Text(R.string.dangerousapps_copy_method_oplus_debug_package)
        DangerousAppsCopyKey.METHOD_OPLUS_PACKAGE_MANAGER -> CopyEntry.Text(R.string.dangerousapps_copy_method_oplus_package_manager)
        DangerousAppsCopyKey.OPLUS_NOT_COLLECTED -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_not_collected)
        DangerousAppsCopyKey.OPLUS_NOT_EVALUATED -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_not_evaluated)
        DangerousAppsCopyKey.OPLUS_ACCESS_DENIED -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_access_denied)
        DangerousAppsCopyKey.OPLUS_OBSERVED -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_observed)
        DangerousAppsCopyKey.OPLUS_SIZE_LIMIT_EXCEEDED -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_size_limit_exceeded)
        DangerousAppsCopyKey.OPLUS_COMPARISON_COUNTS -> CopyEntry.Text(R.string.dangerousapps_copy_oplus_comparison_counts)
        DangerousAppsCopyKey.LIST_JOIN_LINES ->
            CopyEntry.Text(R.string.dangerousapps_copy_list_join_lines)
    }
}
