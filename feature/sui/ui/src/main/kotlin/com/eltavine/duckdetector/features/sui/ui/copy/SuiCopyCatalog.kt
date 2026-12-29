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

package com.eltavine.duckdetector.features.sui.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.sui.presentation.copy.SuiCopyKey
import com.eltavine.duckdetector.features.sui.ui.R

/** Binds every Sui copy key to one of this feature's Android resources. */
val SuiCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(SuiCopyKey.entries) { key ->
    when (key) {
        SuiCopyKey.TITLE -> CopyEntry.Text(R.string.sui_copy_title)
        SuiCopyKey.SUBTITLE_LOADING -> CopyEntry.Text(R.string.sui_copy_subtitle_loading)
        SuiCopyKey.SUBTITLE_FAILED -> CopyEntry.Text(R.string.sui_copy_subtitle_failed)
        SuiCopyKey.SUBTITLE_READY -> CopyEntry.Text(R.string.sui_copy_subtitle_ready)
        SuiCopyKey.SUBTITLE_BINDER_COUNT -> CopyEntry.Plural(R.plurals.sui_copy_subtitle_binder_count)
        SuiCopyKey.SUBTITLE_ARTIFACT_COUNT -> CopyEntry.Plural(R.plurals.sui_copy_subtitle_artifact_count)
        SuiCopyKey.VERDICT_SCANNING -> CopyEntry.Text(R.string.sui_copy_verdict_scanning)
        SuiCopyKey.VERDICT_SCAN_FAILED -> CopyEntry.Text(R.string.sui_copy_verdict_scan_failed)
        SuiCopyKey.VERDICT_RUNTIME_DETECTED -> CopyEntry.Text(R.string.sui_copy_verdict_runtime_detected)
        SuiCopyKey.VERDICT_BINDER_TIMING_ANOMALY -> CopyEntry.Text(R.string.sui_copy_verdict_binder_timing_anomaly)
        SuiCopyKey.VERDICT_ARTIFACTS_OBSERVED -> CopyEntry.Text(R.string.sui_copy_verdict_artifacts_observed)
        SuiCopyKey.VERDICT_INCOMPLETE_COVERAGE -> CopyEntry.Text(R.string.sui_copy_verdict_incomplete_coverage)
        SuiCopyKey.VERDICT_NOT_EVALUATED -> CopyEntry.Text(R.string.sui_copy_verdict_not_evaluated)
        SuiCopyKey.VERDICT_NO_QUALIFYING_SIGNALS -> CopyEntry.Text(R.string.sui_copy_verdict_no_qualifying_signals)
        SuiCopyKey.VERDICT_NO_SIGNALS_OBSERVED -> CopyEntry.Text(R.string.sui_copy_verdict_no_signals_observed)
        SuiCopyKey.SUMMARY_LOADING -> CopyEntry.Text(R.string.sui_copy_summary_loading)
        SuiCopyKey.SUMMARY_FAILED_FALLBACK -> CopyEntry.Text(R.string.sui_copy_summary_failed_fallback)
        SuiCopyKey.SUMMARY_DETECTED -> CopyEntry.Text(R.string.sui_copy_summary_detected)
        SuiCopyKey.SUMMARY_TIMING_ANOMALY -> CopyEntry.Text(R.string.sui_copy_summary_timing_anomaly)
        SuiCopyKey.SUMMARY_ARTIFACT -> CopyEntry.Text(R.string.sui_copy_summary_artifact)
        SuiCopyKey.SUMMARY_UNAVAILABLE -> CopyEntry.Text(R.string.sui_copy_summary_unavailable)
        SuiCopyKey.SUMMARY_NOT_PROBED -> CopyEntry.Text(R.string.sui_copy_summary_not_probed)
        SuiCopyKey.SUMMARY_EXPERIMENTAL_TIMING -> CopyEntry.Text(R.string.sui_copy_summary_experimental_timing)
        SuiCopyKey.SUMMARY_NO_EVIDENCE -> CopyEntry.Text(R.string.sui_copy_summary_no_evidence)
        SuiCopyKey.VALUE_COUNT -> CopyEntry.Text(R.string.sui_copy_value_count)
        SuiCopyKey.VALUE_NA -> CopyEntry.Text(R.string.sui_copy_value_na)
        SuiCopyKey.VALUE_PENDING -> CopyEntry.Text(R.string.sui_copy_value_pending)
        SuiCopyKey.VALUE_ERROR -> CopyEntry.Text(R.string.sui_copy_value_error)
        SuiCopyKey.VALUE_PARTIAL -> CopyEntry.Text(R.string.sui_copy_value_partial)
        SuiCopyKey.VALUE_CHECKED -> CopyEntry.Text(R.string.sui_copy_value_checked)
        SuiCopyKey.STATE_DETECTED -> CopyEntry.Text(R.string.sui_copy_state_detected)
        SuiCopyKey.STATE_TIMING_ANOMALY -> CopyEntry.Text(R.string.sui_copy_state_timing_anomaly)
        SuiCopyKey.STATE_ARTIFACT_OBSERVED -> CopyEntry.Text(R.string.sui_copy_state_artifact_observed)
        SuiCopyKey.STATE_EXPERIMENTAL_KERNEL_TIMING -> CopyEntry.Text(R.string.sui_copy_state_experimental_kernel_timing)
        SuiCopyKey.STATE_CONTEXT_ONLY -> CopyEntry.Text(R.string.sui_copy_state_context_only)
        SuiCopyKey.STATE_NOT_OBSERVED -> CopyEntry.Text(R.string.sui_copy_state_not_observed)
        SuiCopyKey.STATE_UNAVAILABLE -> CopyEntry.Text(R.string.sui_copy_state_unavailable)
        SuiCopyKey.STATE_UNSUPPORTED -> CopyEntry.Text(R.string.sui_copy_state_unsupported)
        SuiCopyKey.STATE_DIAGNOSTIC_UNAVAILABLE -> CopyEntry.Text(R.string.sui_copy_state_diagnostic_unavailable)
        SuiCopyKey.FACT_CRITICAL -> CopyEntry.Text(R.string.sui_copy_fact_critical)
        SuiCopyKey.FACT_REVIEW -> CopyEntry.Text(R.string.sui_copy_fact_review)
        SuiCopyKey.FACT_BINDER -> CopyEntry.Text(R.string.sui_copy_fact_binder)
        SuiCopyKey.FACT_COVERAGE -> CopyEntry.Text(R.string.sui_copy_fact_coverage)
        SuiCopyKey.ROW_SIGNALS -> CopyEntry.Text(R.string.sui_copy_row_signals)
        SuiCopyKey.SECTION_BINDER -> CopyEntry.Text(R.string.sui_copy_section_binder)
        SuiCopyKey.SECTION_TIMING -> CopyEntry.Text(R.string.sui_copy_section_timing)
        SuiCopyKey.SECTION_MOUNTS -> CopyEntry.Text(R.string.sui_copy_section_mounts)
        SuiCopyKey.SECTION_FILES -> CopyEntry.Text(R.string.sui_copy_section_files)
        SuiCopyKey.SECTION_PROCESS -> CopyEntry.Text(R.string.sui_copy_section_process)
        SuiCopyKey.SECTION_PACKAGES -> CopyEntry.Text(R.string.sui_copy_section_packages)
        SuiCopyKey.SECTION_ENVIRONMENT -> CopyEntry.Text(R.string.sui_copy_section_environment)
        SuiCopyKey.SECTION_DIAGNOSTICS -> CopyEntry.Text(R.string.sui_copy_section_diagnostics)
        SuiCopyKey.SECTION_COVERAGE -> CopyEntry.Text(R.string.sui_copy_section_coverage)
        SuiCopyKey.LABEL_DIRECT_BINDER -> CopyEntry.Text(R.string.sui_copy_label_direct_binder)
        SuiCopyKey.LABEL_LEGACY_BROADCAST -> CopyEntry.Text(R.string.sui_copy_label_legacy_broadcast)
        SuiCopyKey.LABEL_NATIVE_ISOLATED_MOUNTS -> CopyEntry.Text(R.string.sui_copy_label_native_isolated_mounts)
        SuiCopyKey.LABEL_LEGACY_RAW_BINDER -> CopyEntry.Text(R.string.sui_copy_label_legacy_raw_binder)
        SuiCopyKey.LABEL_ORIGINAL_BINDER_TIMING -> CopyEntry.Text(R.string.sui_copy_label_original_binder_timing)
        SuiCopyKey.LABEL_PAIRED_KERNEL_TIMING -> CopyEntry.Text(R.string.sui_copy_label_paired_kernel_timing)
        SuiCopyKey.LABEL_ISOLATED_COVERAGE -> CopyEntry.Text(R.string.sui_copy_label_isolated_coverage)
        SuiCopyKey.LABEL_PASSIVE_COVERAGE -> CopyEntry.Text(R.string.sui_copy_label_passive_coverage)
        SuiCopyKey.LABEL_ISOLATED_SUI_BINDER -> CopyEntry.Text(R.string.sui_copy_label_isolated_sui_binder)
        SuiCopyKey.LABEL_ISOLATED_LEGACY_RAW_BINDER -> CopyEntry.Text(R.string.sui_copy_label_isolated_legacy_raw_binder)
        SuiCopyKey.LABEL_ISOLATED_LEGACY_SHIZUKU_BROADCAST -> CopyEntry.Text(R.string.sui_copy_label_isolated_legacy_shizuku_broadcast)
        SuiCopyKey.LABEL_ISOLATED_PASSIVE_COVERAGE -> CopyEntry.Text(R.string.sui_copy_label_isolated_passive_coverage)
        SuiCopyKey.LABEL_SUI_MOUNT_ARTIFACTS -> CopyEntry.Text(R.string.sui_copy_label_sui_mount_artifacts)
        SuiCopyKey.LABEL_MOUNTINFO -> CopyEntry.Text(R.string.sui_copy_label_mountinfo)
        SuiCopyKey.LABEL_PROCESS_MAPPINGS -> CopyEntry.Text(R.string.sui_copy_label_process_mappings)
        SuiCopyKey.LABEL_FILE_DESCRIPTORS -> CopyEntry.Text(R.string.sui_copy_label_file_descriptors)
        SuiCopyKey.LABEL_MOUNT_TABLE -> CopyEntry.Text(R.string.sui_copy_label_mount_table)
        SuiCopyKey.LABEL_SELINUX_CONTEXT -> CopyEntry.Text(R.string.sui_copy_label_selinux_context)
        SuiCopyKey.LABEL_SUI_MANAGER -> CopyEntry.Text(R.string.sui_copy_label_sui_manager)
        SuiCopyKey.LABEL_ISOLATED_PREFIX -> CopyEntry.Text(R.string.sui_copy_label_isolated_prefix)
        SuiCopyKey.DETAIL_ACTIVITY_MANAGER_UNAVAILABLE -> CopyEntry.Text(R.string.sui_copy_detail_activity_manager_unavailable)
        SuiCopyKey.DETAIL_DEADLINE_EXCEEDED -> CopyEntry.Text(R.string.sui_copy_detail_deadline_exceeded)
        SuiCopyKey.DETAIL_SHIZUKU_TARGET_INSTALLED -> CopyEntry.Text(R.string.sui_copy_detail_shizuku_target_installed)
        SuiCopyKey.DETAIL_BROADCAST_REJECTED -> CopyEntry.Text(R.string.sui_copy_detail_broadcast_rejected)
        SuiCopyKey.DETAIL_NO_SERVER_CALLBACK -> CopyEntry.Text(R.string.sui_copy_detail_no_server_callback)
        SuiCopyKey.DETAIL_CALLBACK_WITHOUT_BINDER -> CopyEntry.Text(R.string.sui_copy_detail_callback_without_binder)
        SuiCopyKey.DETAIL_SERVICE_DESCRIPTOR -> CopyEntry.Text(R.string.sui_copy_detail_service_descriptor)
        SuiCopyKey.DETAIL_UNEXPECTED_SERVICE_DESCRIPTOR -> CopyEntry.Text(R.string.sui_copy_detail_unexpected_service_descriptor)
        SuiCopyKey.DETAIL_DESCRIPTOR_DEADLINE_EXCEEDED -> CopyEntry.Text(R.string.sui_copy_detail_descriptor_deadline_exceeded)
        SuiCopyKey.DETAIL_NO_ROOT_MOUNT_RECORD -> CopyEntry.Text(R.string.sui_copy_detail_no_root_mount_record)
        SuiCopyKey.DETAIL_NO_SUI_MOUNT_MARKER -> CopyEntry.Text(R.string.sui_copy_detail_no_sui_mount_marker)
        SuiCopyKey.DETAIL_MOUNTINFO_UNAVAILABLE -> CopyEntry.Text(R.string.sui_copy_detail_mountinfo_unavailable)
        SuiCopyKey.DETAIL_NATIVE_SCAN_UNAVAILABLE -> CopyEntry.Text(R.string.sui_copy_detail_native_scan_unavailable)
        SuiCopyKey.DETAIL_UNEXPECTED_ISOLATED_UID -> CopyEntry.Text(R.string.sui_copy_detail_unexpected_isolated_uid)
        SuiCopyKey.DETAIL_UNSUPPORTED_AIDL_LAYOUT -> CopyEntry.Text(R.string.sui_copy_detail_unsupported_aidl_layout)
        SuiCopyKey.DETAIL_TARGET_ABSENCE_UNVERIFIED_SKIPPED -> CopyEntry.Text(R.string.sui_copy_detail_target_absence_unverified_skipped)
        SuiCopyKey.DETAIL_ISOLATED_SERVICE_UNAVAILABLE -> CopyEntry.Text(R.string.sui_copy_detail_isolated_service_unavailable)
        SuiCopyKey.DETAIL_ISOLATED_TRANSACTION_REJECTED -> CopyEntry.Text(R.string.sui_copy_detail_isolated_transaction_rejected)
        SuiCopyKey.DETAIL_INCOMPLETE_PASSIVE_STREAM -> CopyEntry.Text(R.string.sui_copy_detail_incomplete_passive_stream)
        SuiCopyKey.DETAIL_INVALID_ISOLATED_RESULT_COUNT -> CopyEntry.Text(R.string.sui_copy_detail_invalid_isolated_result_count)
        SuiCopyKey.DETAIL_UNEXPECTED_ISOLATED_RESULT_LABEL -> CopyEntry.Text(R.string.sui_copy_detail_unexpected_isolated_result_label)
        SuiCopyKey.DETAIL_TARGET_ABSENCE_UNVERIFIED -> CopyEntry.Text(R.string.sui_copy_detail_target_absence_unverified)
        SuiCopyKey.DETAIL_PREVIOUS_TIMING_WORKER_RUNNING -> CopyEntry.Text(R.string.sui_copy_detail_previous_timing_worker_running)
        SuiCopyKey.DETAIL_TIMING_DEADLINE_EXCEEDED -> CopyEntry.Text(R.string.sui_copy_detail_timing_deadline_exceeded)
        SuiCopyKey.DETAIL_COMPOSED_PAIR -> CopyEntry.Text(R.string.sui_copy_detail_composed_pair)
        SuiCopyKey.DETAIL_ELAPSED_SUFFIX -> CopyEntry.Text(R.string.sui_copy_detail_elapsed_suffix)
        SuiCopyKey.DETAIL_ISOLATED_UID_PREFIX -> CopyEntry.Text(R.string.sui_copy_detail_isolated_uid_prefix)
    }
}
