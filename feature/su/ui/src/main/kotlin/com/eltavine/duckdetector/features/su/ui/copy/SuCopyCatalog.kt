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

package com.eltavine.duckdetector.features.su.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import com.eltavine.duckdetector.features.su.ui.R

/** Binds every SU copy key to one of the feature's own Android resources. */
val SuCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(SuCopyKey.entries) { key ->
    when (key) {
        SuCopyKey.TITLE -> CopyEntry.Text(R.string.su_copy_title)
        SuCopyKey.SUBTITLE_LOADING -> CopyEntry.Text(R.string.su_copy_subtitle_loading)
        SuCopyKey.SUBTITLE_FAILED -> CopyEntry.Text(R.string.su_copy_subtitle_failed)
        SuCopyKey.SUBTITLE_READY_NATIVE -> CopyEntry.Text(R.string.su_copy_subtitle_ready_native)
        SuCopyKey.SUBTITLE_READY_FALLBACK -> CopyEntry.Text(R.string.su_copy_subtitle_ready_fallback)
        SuCopyKey.VERDICT_LOADING -> CopyEntry.Text(R.string.su_copy_verdict_loading)
        SuCopyKey.VERDICT_FAILED -> CopyEntry.Text(R.string.su_copy_verdict_failed)
        SuCopyKey.VERDICT_DAEMON_DETECTED -> CopyEntry.Text(R.string.su_copy_verdict_daemon_detected)
        SuCopyKey.VERDICT_ABNORMAL_CONTEXT -> CopyEntry.Text(R.string.su_copy_verdict_abnormal_context)
        SuCopyKey.VERDICT_SU_BINARY_DETECTED -> CopyEntry.Text(R.string.su_copy_verdict_su_binary_detected)
        SuCopyKey.VERDICT_NO_INDICATORS_LIMITED -> CopyEntry.Text(R.string.su_copy_verdict_no_indicators_limited)
        SuCopyKey.VERDICT_NO_INDICATORS -> CopyEntry.Text(R.string.su_copy_verdict_no_indicators)
        SuCopyKey.SUMMARY_LOADING -> CopyEntry.Text(R.string.su_copy_summary_loading)
        SuCopyKey.SUMMARY_FAILED -> CopyEntry.Text(R.string.su_copy_summary_failed)
        SuCopyKey.ERROR_SCAN_FAILED -> CopyEntry.Text(R.string.su_copy_error_scan_failed)
        SuCopyKey.SUMMARY_DAEMON_FOOTPRINTS -> CopyEntry.Text(R.string.su_copy_summary_daemon_footprints)
        SuCopyKey.SUMMARY_ABNORMAL_CONTEXT -> CopyEntry.Text(R.string.su_copy_summary_abnormal_context)
        SuCopyKey.SUMMARY_SU_BINARIES -> CopyEntry.Text(R.string.su_copy_summary_su_binaries)
        SuCopyKey.SUMMARY_PROC_UNAVAILABLE -> CopyEntry.Text(R.string.su_copy_summary_proc_unavailable)
        SuCopyKey.SUMMARY_CLEAN -> CopyEntry.Text(R.string.su_copy_summary_clean)
        SuCopyKey.VALUE_PENDING -> CopyEntry.Text(R.string.su_copy_value_pending)
        SuCopyKey.VALUE_ERROR -> CopyEntry.Text(R.string.su_copy_value_error)
        SuCopyKey.VALUE_FAILED -> CopyEntry.Text(R.string.su_copy_value_failed)
        SuCopyKey.VALUE_LOADING -> CopyEntry.Text(R.string.su_copy_value_loading)
        SuCopyKey.VALUE_NONE -> CopyEntry.Text(R.string.su_copy_value_none)
        SuCopyKey.VALUE_NOT_AVAILABLE -> CopyEntry.Text(R.string.su_copy_value_not_available)
        SuCopyKey.VALUE_UNAVAILABLE -> CopyEntry.Text(R.string.su_copy_value_unavailable)
        SuCopyKey.VALUE_ABNORMAL -> CopyEntry.Text(R.string.su_copy_value_abnormal)
        SuCopyKey.VALUE_NORMAL -> CopyEntry.Text(R.string.su_copy_value_normal)
        SuCopyKey.VALUE_UNKNOWN -> CopyEntry.Text(R.string.su_copy_value_unknown)
        SuCopyKey.VALUE_JNI_SYSCALL_SCAN -> CopyEntry.Text(R.string.su_copy_value_jni_syscall_scan)
        SuCopyKey.VALUE_FALLBACK_SELF_READ -> CopyEntry.Text(R.string.su_copy_value_fallback_self_read)
        SuCopyKey.DAEMON_NAMES_OVERFLOW -> CopyEntry.Text(R.string.su_copy_daemon_names_overflow)
        SuCopyKey.FACT_ARTIFACTS -> CopyEntry.Text(R.string.su_copy_fact_artifacts)
        SuCopyKey.FACT_DAEMONS -> CopyEntry.Text(R.string.su_copy_fact_daemons)
        SuCopyKey.FACT_CONTEXT -> CopyEntry.Text(R.string.su_copy_fact_context)
        SuCopyKey.FACT_PROCESSES -> CopyEntry.Text(R.string.su_copy_fact_processes)
        SuCopyKey.ROW_ROOT_DAEMONS -> CopyEntry.Text(R.string.su_copy_row_root_daemons)
        SuCopyKey.ROW_SU_BINARIES -> CopyEntry.Text(R.string.su_copy_row_su_binaries)
        SuCopyKey.ROW_SELF_CONTEXT -> CopyEntry.Text(R.string.su_copy_row_self_context)
        SuCopyKey.ROW_SUSPICIOUS_PROCESSES -> CopyEntry.Text(R.string.su_copy_row_suspicious_processes)
        SuCopyKey.ROW_PROBE_PATH -> CopyEntry.Text(R.string.su_copy_row_probe_path)
        SuCopyKey.DETAIL_NO_SELF_CONTEXT -> CopyEntry.Text(R.string.su_copy_detail_no_self_context)
        SuCopyKey.DETAIL_NO_SUSPICIOUS_PROCESSES -> CopyEntry.Text(R.string.su_copy_detail_no_suspicious_processes)
        SuCopyKey.DETAIL_NATIVE_UNAVAILABLE -> CopyEntry.Text(R.string.su_copy_detail_native_unavailable)
        SuCopyKey.DETAIL_PROBE_NATIVE -> CopyEntry.Text(R.string.su_copy_detail_probe_native)
        SuCopyKey.DETAIL_PROBE_FALLBACK -> CopyEntry.Text(R.string.su_copy_detail_probe_fallback)
        SuCopyKey.IMPACT_GATHERING -> CopyEntry.Text(R.string.su_copy_impact_gathering)
        SuCopyKey.IMPACT_SCAN_FAILED -> CopyEntry.Text(R.string.su_copy_impact_scan_failed)
        SuCopyKey.IMPACT_PRIVILEGE_TOOLS -> CopyEntry.Text(R.string.su_copy_impact_privilege_tools)
        SuCopyKey.IMPACT_ROOT_MANAGER -> CopyEntry.Text(R.string.su_copy_impact_root_manager)
        SuCopyKey.IMPACT_SENSITIVE_APPS -> CopyEntry.Text(R.string.su_copy_impact_sensitive_apps)
        SuCopyKey.IMPACT_NO_COMMON_ARTIFACTS -> CopyEntry.Text(R.string.su_copy_impact_no_common_artifacts)
        SuCopyKey.IMPACT_CONTEXT_NORMAL -> CopyEntry.Text(R.string.su_copy_impact_context_normal)
        SuCopyKey.IMPACT_HEURISTIC_NOT_PROOF -> CopyEntry.Text(R.string.su_copy_impact_heuristic_not_proof)
        SuCopyKey.IMPACT_FILE_ADB_CLEAN -> CopyEntry.Text(R.string.su_copy_impact_file_adb_clean)
        SuCopyKey.IMPACT_PROC_UNAVAILABLE -> CopyEntry.Text(R.string.su_copy_impact_proc_unavailable)
        SuCopyKey.IMPACT_ABSENCE_NOT_PROOF -> CopyEntry.Text(R.string.su_copy_impact_absence_not_proof)
        SuCopyKey.METHOD_LABEL_DAEMON_SCAN -> CopyEntry.Text(R.string.su_copy_method_label_daemon_scan)
        SuCopyKey.METHOD_LABEL_FILE_SCAN -> CopyEntry.Text(R.string.su_copy_method_label_file_scan)
        SuCopyKey.METHOD_LABEL_NATIVE_SYSCALL -> CopyEntry.Text(R.string.su_copy_method_label_native_syscall)
        SuCopyKey.METHOD_LABEL_NATIVE_LIBRARY -> CopyEntry.Text(R.string.su_copy_method_label_native_library)
        SuCopyKey.METHOD_SUMMARY_CLEAN -> CopyEntry.Text(R.string.su_copy_method_summary_clean)
        SuCopyKey.METHOD_SUMMARY_PARTIAL -> CopyEntry.Text(R.string.su_copy_method_summary_partial)
        SuCopyKey.METHOD_SUMMARY_SU_FOUND -> CopyEntry.Text(R.string.su_copy_method_summary_su_found)
        SuCopyKey.METHOD_SUMMARY_ROOT_CONTEXT -> CopyEntry.Text(R.string.su_copy_method_summary_root_context)
        SuCopyKey.METHOD_SUMMARY_FALLBACK_ABNORMAL -> CopyEntry.Text(R.string.su_copy_method_summary_fallback_abnormal)
        SuCopyKey.METHOD_SUMMARY_FALLBACK_CONTEXT -> CopyEntry.Text(R.string.su_copy_method_summary_fallback_context)
        SuCopyKey.METHOD_SUMMARY_UNAVAILABLE -> CopyEntry.Text(R.string.su_copy_method_summary_unavailable)
        SuCopyKey.METHOD_SUMMARY_NORMAL -> CopyEntry.Text(R.string.su_copy_method_summary_normal)
        SuCopyKey.METHOD_SUMMARY_LOADED -> CopyEntry.Text(R.string.su_copy_method_summary_loaded)
        SuCopyKey.METHOD_DETAIL_SELF -> CopyEntry.Text(R.string.su_copy_method_detail_self)
        SuCopyKey.METHOD_DETAIL_SELF_WITH_PROCESSES ->
            CopyEntry.Text(R.string.su_copy_method_detail_self_with_processes)
        SuCopyKey.METHOD_DETAIL_CHECKS -> CopyEntry.Text(R.string.su_copy_method_detail_checks)
        SuCopyKey.METHOD_DETAIL_CHECKS_WITH_PROCESSES ->
            CopyEntry.Text(R.string.su_copy_method_detail_checks_with_processes)
        SuCopyKey.METHOD_DETAIL_SELF_AND_CHECKS -> CopyEntry.Text(R.string.su_copy_method_detail_self_and_checks)
        SuCopyKey.METHOD_DETAIL_SELF_CHECKS_AND_PROCESSES ->
            CopyEntry.Text(R.string.su_copy_method_detail_self_checks_and_processes)
        SuCopyKey.METHOD_DETAIL_UNOBSERVED_PATHS ->
            CopyEntry.Plural(R.plurals.su_copy_method_detail_unobserved_paths)
        SuCopyKey.SCAN_SU_PATHS_CHECKED -> CopyEntry.Text(R.string.su_copy_scan_su_paths_checked)
        SuCopyKey.SCAN_DAEMON_PATHS_CHECKED -> CopyEntry.Text(R.string.su_copy_scan_daemon_paths_checked)
        SuCopyKey.SCAN_PROC_CONTEXTS_CHECKED -> CopyEntry.Text(R.string.su_copy_scan_proc_contexts_checked)
        SuCopyKey.SCAN_PROC_READS_DENIED -> CopyEntry.Text(R.string.su_copy_scan_proc_reads_denied)
    }
}
