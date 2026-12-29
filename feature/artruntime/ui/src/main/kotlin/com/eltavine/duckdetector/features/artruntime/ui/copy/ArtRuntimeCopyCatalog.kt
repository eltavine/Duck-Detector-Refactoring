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

package com.eltavine.duckdetector.features.artruntime.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeCopyKey
import com.eltavine.duckdetector.features.artruntime.ui.R

/** Binds every ART runtime copy key to one of the feature's own Android resources. */
val ArtRuntimeCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(ArtRuntimeCopyKey.entries) { key ->
    when (key) {
        ArtRuntimeCopyKey.TITLE -> CopyEntry.Text(R.string.artruntime_copy_title)
        ArtRuntimeCopyKey.SUBTITLE_LOADING -> CopyEntry.Text(R.string.artruntime_copy_subtitle_loading)
        ArtRuntimeCopyKey.SUBTITLE_FAILED -> CopyEntry.Text(R.string.artruntime_copy_subtitle_failed)
        ArtRuntimeCopyKey.SUBTITLE_READY -> CopyEntry.Text(R.string.artruntime_copy_subtitle_ready)
        ArtRuntimeCopyKey.VERDICT_LOADING -> CopyEntry.Text(R.string.artruntime_copy_verdict_loading)
        ArtRuntimeCopyKey.VERDICT_FAILED -> CopyEntry.Text(R.string.artruntime_copy_verdict_failed)
        ArtRuntimeCopyKey.VERDICT_DANGER -> CopyEntry.Plural(R.plurals.artruntime_copy_verdict_danger)
        ArtRuntimeCopyKey.VERDICT_REVIEW -> CopyEntry.Text(R.string.artruntime_copy_verdict_review)
        ArtRuntimeCopyKey.VERDICT_NOT_EVALUATED -> CopyEntry.Text(R.string.artruntime_copy_verdict_not_evaluated)
        ArtRuntimeCopyKey.VERDICT_CLEAN -> CopyEntry.Text(R.string.artruntime_copy_verdict_clean)
        ArtRuntimeCopyKey.SUMMARY_LOADING -> CopyEntry.Text(R.string.artruntime_copy_summary_loading)
        ArtRuntimeCopyKey.SUMMARY_FAILED_PROBE -> CopyEntry.Text(R.string.artruntime_copy_summary_failed_probe)
        ArtRuntimeCopyKey.SUMMARY_FAILED_FALLBACK -> CopyEntry.Text(R.string.artruntime_copy_summary_failed_fallback)
        ArtRuntimeCopyKey.SUMMARY_DANGER -> CopyEntry.Text(R.string.artruntime_copy_summary_danger)
        ArtRuntimeCopyKey.SUMMARY_WARNING -> CopyEntry.Text(R.string.artruntime_copy_summary_warning)
        ArtRuntimeCopyKey.SUMMARY_UNAVAILABLE_FALLBACK -> CopyEntry.Text(R.string.artruntime_copy_summary_unavailable_fallback)
        ArtRuntimeCopyKey.SUMMARY_UNAVAILABLE_RUNTIME_FILES -> CopyEntry.Text(R.string.artruntime_copy_summary_unavailable_runtime_files)
        ArtRuntimeCopyKey.SUMMARY_CLEAN -> CopyEntry.Text(R.string.artruntime_copy_summary_clean)
        ArtRuntimeCopyKey.FACT_METHODS -> CopyEntry.Text(R.string.artruntime_copy_fact_methods)
        ArtRuntimeCopyKey.FACT_DEBUGGER -> CopyEntry.Text(R.string.artruntime_copy_fact_debugger)
        ArtRuntimeCopyKey.FACT_TRACER -> CopyEntry.Text(R.string.artruntime_copy_fact_tracer)
        ArtRuntimeCopyKey.FACT_THREADS -> CopyEntry.Text(R.string.artruntime_copy_fact_threads)
        ArtRuntimeCopyKey.VALUE_PENDING -> CopyEntry.Text(R.string.artruntime_copy_value_pending)
        ArtRuntimeCopyKey.VALUE_ERROR -> CopyEntry.Text(R.string.artruntime_copy_value_error)
        ArtRuntimeCopyKey.VALUE_NOT_AVAILABLE -> CopyEntry.Text(R.string.artruntime_copy_value_not_available)
        ArtRuntimeCopyKey.VALUE_CLEAN -> CopyEntry.Text(R.string.artruntime_copy_value_clean)
        ArtRuntimeCopyKey.VALUE_HOOKED -> CopyEntry.Text(R.string.artruntime_copy_value_hooked)
        ArtRuntimeCopyKey.VALUE_METHOD_RATIO -> CopyEntry.Text(R.string.artruntime_copy_value_method_ratio)
        ArtRuntimeCopyKey.VALUE_ATTACHED -> CopyEntry.Text(R.string.artruntime_copy_value_attached)
        ArtRuntimeCopyKey.VALUE_WAITING -> CopyEntry.Text(R.string.artruntime_copy_value_waiting)
        ArtRuntimeCopyKey.VALUE_OFF -> CopyEntry.Text(R.string.artruntime_copy_value_off)
        ArtRuntimeCopyKey.VALUE_PARTIAL -> CopyEntry.Text(R.string.artruntime_copy_value_partial)
        ArtRuntimeCopyKey.VALUE_UNAVAILABLE -> CopyEntry.Text(R.string.artruntime_copy_value_unavailable)
        ArtRuntimeCopyKey.VALUE_REVIEW -> CopyEntry.Text(R.string.artruntime_copy_value_review)
        ArtRuntimeCopyKey.VALUE_PARTIAL_STATUS -> CopyEntry.Text(R.string.artruntime_copy_value_partial_status)
        ArtRuntimeCopyKey.VALUE_DEBUGGABLE -> CopyEntry.Text(R.string.artruntime_copy_value_debuggable)
        ArtRuntimeCopyKey.VALUE_RELEASE -> CopyEntry.Text(R.string.artruntime_copy_value_release)
        ArtRuntimeCopyKey.VALUE_AGENT_HIT -> CopyEntry.Text(R.string.artruntime_copy_value_agent_hit)
        ArtRuntimeCopyKey.VALUE_GLIB_PAIR -> CopyEntry.Text(R.string.artruntime_copy_value_glib_pair)
        ArtRuntimeCopyKey.VALUE_UNREADABLE_TASKS -> CopyEntry.Text(R.string.artruntime_copy_value_unreadable_tasks)
        ArtRuntimeCopyKey.VALUE_THREADS_WITH_UNREADABLE -> CopyEntry.Text(R.string.artruntime_copy_value_threads_with_unreadable)
        ArtRuntimeCopyKey.VALUE_NATIVE_FLAGGED -> CopyEntry.Text(R.string.artruntime_copy_value_native_flagged)
        ArtRuntimeCopyKey.VALUE_CLEAN_COUNT -> CopyEntry.Text(R.string.artruntime_copy_value_clean_count)
        ArtRuntimeCopyKey.VALUE_COUNT -> CopyEntry.Text(R.string.artruntime_copy_value_count)
        ArtRuntimeCopyKey.VALUE_SECCOMP_BPF -> CopyEntry.Text(R.string.artruntime_copy_value_seccomp_bpf)
        ArtRuntimeCopyKey.VALUE_SECCOMP_STRICT -> CopyEntry.Text(R.string.artruntime_copy_value_seccomp_strict)
        ArtRuntimeCopyKey.VALUE_SECCOMP_OFF -> CopyEntry.Text(R.string.artruntime_copy_value_seccomp_off)
        ArtRuntimeCopyKey.VALUE_AUDITED_PARTIAL -> CopyEntry.Text(R.string.artruntime_copy_value_audited_partial)
        ArtRuntimeCopyKey.METRIC_JAVA_METHODS -> CopyEntry.Text(R.string.artruntime_copy_metric_java_methods)
        ArtRuntimeCopyKey.METRIC_SECCOMP -> CopyEntry.Text(R.string.artruntime_copy_metric_seccomp)
        ArtRuntimeCopyKey.METRIC_ART_DAEMONS -> CopyEntry.Text(R.string.artruntime_copy_metric_art_daemons)
        ArtRuntimeCopyKey.SECTION_TELEMETRY -> CopyEntry.Text(R.string.artruntime_copy_section_telemetry)
        ArtRuntimeCopyKey.SECTION_SIGNALS -> CopyEntry.Text(R.string.artruntime_copy_section_signals)
        ArtRuntimeCopyKey.SECTION_METHODS -> CopyEntry.Text(R.string.artruntime_copy_section_methods)
        ArtRuntimeCopyKey.SECTION_SCAN -> CopyEntry.Text(R.string.artruntime_copy_section_scan)
        ArtRuntimeCopyKey.SIGNAL_LOADING_LABEL -> CopyEntry.Text(R.string.artruntime_copy_signal_loading_label)
        ArtRuntimeCopyKey.SIGNAL_READY_LABEL -> CopyEntry.Text(R.string.artruntime_copy_signal_ready_label)
        ArtRuntimeCopyKey.NO_UNEXPECTED_SIGNALS_DETAIL -> CopyEntry.Text(R.string.artruntime_copy_no_unexpected_signals_detail)
        ArtRuntimeCopyKey.SIGNAL_METHOD_NATIVE_VALUE -> CopyEntry.Text(R.string.artruntime_copy_signal_method_native_value)
        ArtRuntimeCopyKey.SIGNAL_METHOD_NATIVE_DETAIL -> CopyEntry.Text(R.string.artruntime_copy_signal_method_native_detail)
        ArtRuntimeCopyKey.SIGNAL_TRACER_LABEL -> CopyEntry.Text(R.string.artruntime_copy_signal_tracer_label)
        ArtRuntimeCopyKey.SIGNAL_TRACER_VALUE -> CopyEntry.Text(R.string.artruntime_copy_signal_tracer_value)
        ArtRuntimeCopyKey.SIGNAL_TRACER_DETAIL -> CopyEntry.Text(R.string.artruntime_copy_signal_tracer_detail)
        ArtRuntimeCopyKey.SIGNAL_JDWP_LABEL -> CopyEntry.Text(R.string.artruntime_copy_signal_jdwp_label)
        ArtRuntimeCopyKey.SIGNAL_JDWP_CONNECTED -> CopyEntry.Text(R.string.artruntime_copy_signal_jdwp_connected)
        ArtRuntimeCopyKey.SIGNAL_JDWP_DETAIL -> CopyEntry.Text(R.string.artruntime_copy_signal_jdwp_detail)
        ArtRuntimeCopyKey.SIGNAL_SECCOMP_LABEL -> CopyEntry.Text(R.string.artruntime_copy_signal_seccomp_label)
        ArtRuntimeCopyKey.SIGNAL_SECCOMP_VALUE -> CopyEntry.Text(R.string.artruntime_copy_signal_seccomp_value)
        ArtRuntimeCopyKey.SIGNAL_SECCOMP_DETAIL -> CopyEntry.Text(R.string.artruntime_copy_signal_seccomp_detail)
        ArtRuntimeCopyKey.SIGNAL_AGENT_LABEL -> CopyEntry.Text(R.string.artruntime_copy_signal_agent_label)
        ArtRuntimeCopyKey.SIGNAL_AGENT_VALUE -> CopyEntry.Plural(R.plurals.artruntime_copy_signal_agent_value)
        ArtRuntimeCopyKey.SIGNAL_AGENT_DETAIL -> CopyEntry.Text(R.string.artruntime_copy_signal_agent_detail)
        ArtRuntimeCopyKey.SIGNAL_GLIB_LABEL -> CopyEntry.Text(R.string.artruntime_copy_signal_glib_label)
        ArtRuntimeCopyKey.SIGNAL_GLIB_VALUE -> CopyEntry.Text(R.string.artruntime_copy_signal_glib_value)
        ArtRuntimeCopyKey.SIGNAL_GLIB_DETAIL -> CopyEntry.Text(R.string.artruntime_copy_signal_glib_detail)
        ArtRuntimeCopyKey.PROBE_METHOD_MODIFIERS -> CopyEntry.Text(R.string.artruntime_copy_probe_method_modifiers)
        ArtRuntimeCopyKey.PROBE_DEBUGGER_TRACER -> CopyEntry.Text(R.string.artruntime_copy_probe_debugger_tracer)
        ArtRuntimeCopyKey.PROBE_TASK_THREADS -> CopyEntry.Text(R.string.artruntime_copy_probe_task_threads)
        ArtRuntimeCopyKey.METHOD_DETAIL_MODIFIERS -> CopyEntry.Text(R.string.artruntime_copy_method_detail_modifiers)
        ArtRuntimeCopyKey.METHOD_DETAIL_DEBUGGER -> CopyEntry.Text(R.string.artruntime_copy_method_detail_debugger)
        ArtRuntimeCopyKey.METHOD_DETAIL_THREADS -> CopyEntry.Text(R.string.artruntime_copy_method_detail_threads)
        ArtRuntimeCopyKey.ROW_SCAN_DEBUGGABLE_LABEL -> CopyEntry.Text(R.string.artruntime_copy_row_scan_debuggable_label)
        ArtRuntimeCopyKey.ROW_SCAN_METHODS_LABEL -> CopyEntry.Text(R.string.artruntime_copy_row_scan_methods_label)
        ArtRuntimeCopyKey.THREAD_GROUP_ART_DAEMONS -> CopyEntry.Text(R.string.artruntime_copy_thread_group_art_daemons)
        ArtRuntimeCopyKey.THREAD_GROUP_INSTRUMENTATION -> CopyEntry.Text(R.string.artruntime_copy_thread_group_instrumentation)
        ArtRuntimeCopyKey.THREAD_GROUP_APP_NATIVE -> CopyEntry.Text(R.string.artruntime_copy_thread_group_app_native)
        ArtRuntimeCopyKey.INSPECTOR_ACTION -> CopyEntry.Text(R.string.artruntime_copy_inspector_action)
        ArtRuntimeCopyKey.INSPECTOR_TITLE -> CopyEntry.Text(R.string.artruntime_copy_inspector_title)
        ArtRuntimeCopyKey.INSPECTOR_SUMMARY -> CopyEntry.Text(R.string.artruntime_copy_inspector_summary)
        ArtRuntimeCopyKey.INSPECTOR_CLOSE -> CopyEntry.Text(R.string.artruntime_copy_inspector_close)
        ArtRuntimeCopyKey.INSPECTOR_OVERVIEW -> CopyEntry.Text(R.string.artruntime_copy_inspector_overview)
        ArtRuntimeCopyKey.INSPECTOR_TOTAL_THREADS -> CopyEntry.Text(R.string.artruntime_copy_inspector_total_threads)
        ArtRuntimeCopyKey.INSPECTOR_EMPTY_TITLE -> CopyEntry.Text(R.string.artruntime_copy_inspector_empty_title)
        ArtRuntimeCopyKey.INSPECTOR_EMPTY_SUMMARY -> CopyEntry.Text(R.string.artruntime_copy_inspector_empty_summary)
    }
}
