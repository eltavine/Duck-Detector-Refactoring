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

package com.eltavine.duckdetector.features.heapresidue.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.heapresidue.presentation.copy.HeapResidueCopyKey
import com.eltavine.duckdetector.features.heapresidue.ui.R

/** Binds every heap residue copy key to one of the feature's own Android resources. */
val HeapResidueCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(HeapResidueCopyKey.entries) { key ->
    when (key) {
        HeapResidueCopyKey.TITLE -> CopyEntry.Text(R.string.heapresidue_copy_title)
        HeapResidueCopyKey.SUBTITLE -> CopyEntry.Text(R.string.heapresidue_copy_subtitle)
        HeapResidueCopyKey.VERDICT_SCANNING -> CopyEntry.Text(R.string.heapresidue_copy_verdict_scanning)
        HeapResidueCopyKey.VERDICT_PROBE_UNAVAILABLE -> CopyEntry.Text(R.string.heapresidue_copy_verdict_probe_unavailable)
        HeapResidueCopyKey.VERDICT_NOT_EVALUATED -> CopyEntry.Text(R.string.heapresidue_copy_verdict_not_evaluated)
        HeapResidueCopyKey.VERDICT_UNSUPPORTED -> CopyEntry.Text(R.string.heapresidue_copy_verdict_unsupported)
        HeapResidueCopyKey.VERDICT_INCONCLUSIVE -> CopyEntry.Text(R.string.heapresidue_copy_verdict_inconclusive)
        HeapResidueCopyKey.VERDICT_NO_TARGET_TRACE -> CopyEntry.Text(R.string.heapresidue_copy_verdict_no_target_trace)
        HeapResidueCopyKey.VERDICT_TARGET_TRACES_OBSERVED ->
            CopyEntry.Text(R.string.heapresidue_copy_verdict_target_traces_observed)
        HeapResidueCopyKey.SUMMARY_LOADING -> CopyEntry.Text(R.string.heapresidue_copy_summary_loading)
        HeapResidueCopyKey.SUMMARY_FAILED -> CopyEntry.Text(R.string.heapresidue_copy_summary_failed)
        HeapResidueCopyKey.FAILURE_CAPTURE_TIMEOUT -> CopyEntry.Text(R.string.heapresidue_copy_failure_capture_timeout)
        HeapResidueCopyKey.SUMMARY_NOT_EVALUATED -> CopyEntry.Text(R.string.heapresidue_copy_summary_not_evaluated)
        HeapResidueCopyKey.SUMMARY_UNSUPPORTED -> CopyEntry.Text(R.string.heapresidue_copy_summary_unsupported)
        HeapResidueCopyKey.SUMMARY_UNAVAILABLE -> CopyEntry.Text(R.string.heapresidue_copy_summary_unavailable)
        HeapResidueCopyKey.SUMMARY_INCONCLUSIVE -> CopyEntry.Text(R.string.heapresidue_copy_summary_inconclusive)
        HeapResidueCopyKey.SUMMARY_OBSERVED -> CopyEntry.Text(R.string.heapresidue_copy_summary_observed)
        HeapResidueCopyKey.SUMMARY_NOT_OBSERVED -> CopyEntry.Text(R.string.heapresidue_copy_summary_not_observed)
        HeapResidueCopyKey.VALUE_PENDING -> CopyEntry.Text(R.string.heapresidue_copy_value_pending)
        HeapResidueCopyKey.VALUE_UNAVAILABLE -> CopyEntry.Text(R.string.heapresidue_copy_value_unavailable)
        HeapResidueCopyKey.VALUE_UNSUPPORTED -> CopyEntry.Text(R.string.heapresidue_copy_value_unsupported)
        HeapResidueCopyKey.VALUE_INCONCLUSIVE -> CopyEntry.Text(R.string.heapresidue_copy_value_inconclusive)
        HeapResidueCopyKey.VALUE_NOT_EVALUATED -> CopyEntry.Text(R.string.heapresidue_copy_value_not_evaluated)
        HeapResidueCopyKey.VALUE_UNKNOWN -> CopyEntry.Text(R.string.heapresidue_copy_value_unknown)
        HeapResidueCopyKey.VALUE_SNAPSHOT_COLLECTED -> CopyEntry.Text(R.string.heapresidue_copy_value_snapshot_collected)
        HeapResidueCopyKey.VALUE_ARGUMENT_TRACE -> CopyEntry.Text(R.string.heapresidue_copy_value_argument_trace)
        HeapResidueCopyKey.VALUE_LOW_CONFIDENCE -> CopyEntry.Text(R.string.heapresidue_copy_value_low_confidence)
        HeapResidueCopyKey.VALUE_HISTORICAL_COVERAGE_UNKNOWN ->
            CopyEntry.Text(R.string.heapresidue_copy_value_historical_coverage_unknown)
        HeapResidueCopyKey.VALUE_AUDITED_BASELINE -> CopyEntry.Text(R.string.heapresidue_copy_value_audited_baseline)
        HeapResidueCopyKey.VALUE_NEWER_THAN_AUDITED -> CopyEntry.Text(R.string.heapresidue_copy_value_newer_than_audited)
        HeapResidueCopyKey.VALUE_PRERELEASE_BUILD -> CopyEntry.Text(R.string.heapresidue_copy_value_prerelease_build)
        HeapResidueCopyKey.VALUE_SAVED_LOCALLY -> CopyEntry.Text(R.string.heapresidue_copy_value_saved_locally)
        HeapResidueCopyKey.VALUE_SIZE_LIMIT_EXCEEDED ->
            CopyEntry.Text(R.string.heapresidue_copy_value_size_limit_exceeded)
        HeapResidueCopyKey.VALUE_RETENTION_FAILED -> CopyEntry.Text(R.string.heapresidue_copy_value_retention_failed)
        HeapResidueCopyKey.VALUE_STAGE_BINDING -> CopyEntry.Text(R.string.heapresidue_copy_value_stage_binding)
        HeapResidueCopyKey.VALUE_STAGE_HIDDEN_API -> CopyEntry.Text(R.string.heapresidue_copy_value_stage_hidden_api)
        HeapResidueCopyKey.VALUE_STAGE_DUMP -> CopyEntry.Text(R.string.heapresidue_copy_value_stage_dump)
        HeapResidueCopyKey.VALUE_STAGE_TIMEOUT -> CopyEntry.Text(R.string.heapresidue_copy_value_stage_timeout)
        HeapResidueCopyKey.VALUE_STAGE_MALFORMED_HPROF ->
            CopyEntry.Text(R.string.heapresidue_copy_value_stage_malformed_hprof)
        HeapResidueCopyKey.VALUE_STAGE_STREAM -> CopyEntry.Text(R.string.heapresidue_copy_value_stage_stream)
        HeapResidueCopyKey.LABEL_TRACES -> CopyEntry.Text(R.string.heapresidue_copy_label_traces)
        HeapResidueCopyKey.LABEL_ARGUMENTS -> CopyEntry.Text(R.string.heapresidue_copy_label_arguments)
        HeapResidueCopyKey.LABEL_SNAPSHOT -> CopyEntry.Text(R.string.heapresidue_copy_label_snapshot)
        HeapResidueCopyKey.LABEL_COVERAGE -> CopyEntry.Text(R.string.heapresidue_copy_label_coverage)
        HeapResidueCopyKey.ROW_ANDROID_RELEASE -> CopyEntry.Text(R.string.heapresidue_copy_row_android_release)
        HeapResidueCopyKey.ROW_DUMP_BYTES_PARSED -> CopyEntry.Text(R.string.heapresidue_copy_row_dump_bytes_parsed)
        HeapResidueCopyKey.ROW_STARTUP_ARGUMENT_STRINGS ->
            CopyEntry.Text(R.string.heapresidue_copy_row_startup_argument_strings)
        HeapResidueCopyKey.ROW_AGE_AT_DUMP_ENTRY -> CopyEntry.Text(R.string.heapresidue_copy_row_age_at_dump_entry)
        HeapResidueCopyKey.ROW_DUMP_CALL_DURATION ->
            CopyEntry.Text(R.string.heapresidue_copy_row_dump_call_duration)
        HeapResidueCopyKey.ROW_GC_COUNT_BEFORE_DUMP ->
            CopyEntry.Text(R.string.heapresidue_copy_row_gc_count_before_dump)
        HeapResidueCopyKey.ROW_LOCAL_DEBUG_RETENTION ->
            CopyEntry.Text(R.string.heapresidue_copy_row_local_debug_retention)
        HeapResidueCopyKey.ROW_UNAVAILABLE_STAGE -> CopyEntry.Text(R.string.heapresidue_copy_row_unavailable_stage)
        HeapResidueCopyKey.ROW_PROBE_DETAIL -> CopyEntry.Text(R.string.heapresidue_copy_row_probe_detail)
        HeapResidueCopyKey.ROW_INTERPRETATION -> CopyEntry.Text(R.string.heapresidue_copy_row_interpretation)
        HeapResidueCopyKey.ROW_ISOLATED_ART_HEAP_CAPTURE ->
            CopyEntry.Text(R.string.heapresidue_copy_row_isolated_art_heap_capture)
        HeapResidueCopyKey.ROW_STARTUP_ARGUMENT_MATCHING ->
            CopyEntry.Text(R.string.heapresidue_copy_row_startup_argument_matching)
        HeapResidueCopyKey.DETAIL_COVERAGE -> CopyEntry.Text(R.string.heapresidue_copy_detail_coverage)
        HeapResidueCopyKey.DETAIL_RELEASE_AUDITED -> CopyEntry.Text(R.string.heapresidue_copy_detail_release_audited)
        HeapResidueCopyKey.DETAIL_RELEASE_NEWER -> CopyEntry.Text(R.string.heapresidue_copy_detail_release_newer)
        HeapResidueCopyKey.DETAIL_RELEASE_PRERELEASE ->
            CopyEntry.Text(R.string.heapresidue_copy_detail_release_prerelease)
        HeapResidueCopyKey.DETAIL_SIGNAL_ARGUMENT_TRACE ->
            CopyEntry.Text(R.string.heapresidue_copy_detail_signal_argument_trace)
        HeapResidueCopyKey.DETAIL_STARTUP_ARGUMENT_STRINGS ->
            CopyEntry.Text(R.string.heapresidue_copy_detail_startup_argument_strings)
        HeapResidueCopyKey.DETAIL_AGE_AT_DUMP_ENTRY ->
            CopyEntry.Text(R.string.heapresidue_copy_detail_age_at_dump_entry)
        HeapResidueCopyKey.DETAIL_GC_COUNT_BEFORE_DUMP ->
            CopyEntry.Text(R.string.heapresidue_copy_detail_gc_count_before_dump)
        HeapResidueCopyKey.DETAIL_LOCAL_DEBUG_RETENTION ->
            CopyEntry.Text(R.string.heapresidue_copy_detail_local_debug_retention)
        HeapResidueCopyKey.DETAIL_INTERPRETATION -> CopyEntry.Text(R.string.heapresidue_copy_detail_interpretation)
        HeapResidueCopyKey.DETAIL_ISOLATED_ART_HEAP_CAPTURE ->
            CopyEntry.Text(R.string.heapresidue_copy_detail_isolated_art_heap_capture)
        HeapResidueCopyKey.DETAIL_STARTUP_ARGUMENT_MATCHING ->
            CopyEntry.Text(R.string.heapresidue_copy_detail_startup_argument_matching)
        HeapResidueCopyKey.SECTION_SIGNALS -> CopyEntry.Text(R.string.heapresidue_copy_section_signals)
        HeapResidueCopyKey.SECTION_IMPACT -> CopyEntry.Text(R.string.heapresidue_copy_section_impact)
        HeapResidueCopyKey.SECTION_METHODS -> CopyEntry.Text(R.string.heapresidue_copy_section_methods)
        HeapResidueCopyKey.SECTION_SCAN -> CopyEntry.Text(R.string.heapresidue_copy_section_scan)
        HeapResidueCopyKey.PLURAL_TRACES_COUNT -> CopyEntry.Plural(R.plurals.heapresidue_copy_plural_traces_count)
        HeapResidueCopyKey.PLURAL_ARGUMENTS_COUNT ->
            CopyEntry.Plural(R.plurals.heapresidue_copy_plural_arguments_count)
        HeapResidueCopyKey.PLURAL_BYTES_COUNT -> CopyEntry.Plural(R.plurals.heapresidue_copy_plural_bytes_count)
        HeapResidueCopyKey.PLURAL_MILLIS_COUNT -> CopyEntry.Plural(R.plurals.heapresidue_copy_plural_millis_count)
        HeapResidueCopyKey.PLURAL_GC_RUNS_COUNT ->
            CopyEntry.Plural(R.plurals.heapresidue_copy_plural_gc_runs_count)
        HeapResidueCopyKey.PLURAL_TARGET_TRACES_COUNT ->
            CopyEntry.Plural(R.plurals.heapresidue_copy_plural_target_traces_count)
    }
}
