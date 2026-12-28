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

package com.eltavine.duckdetector.features.memory.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyKey
import com.eltavine.duckdetector.features.memory.ui.R

/** Binds every memory card copy key to one of the feature's own Android resources. */
private val MemoryRuntimeCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(MemoryCopyKey.entries) { key ->
    when (key) {
        MemoryCopyKey.TITLE -> CopyEntry.Text(R.string.memory_copy_title)
        MemoryCopyKey.SUBTITLE_LOADING -> CopyEntry.Text(R.string.memory_copy_subtitle_loading)
        MemoryCopyKey.SUBTITLE_FAILED -> CopyEntry.Text(R.string.memory_copy_subtitle_failed)
        MemoryCopyKey.SUBTITLE_READY -> CopyEntry.Text(R.string.memory_copy_subtitle_ready)
        MemoryCopyKey.VERDICT_LOADING -> CopyEntry.Text(R.string.memory_copy_verdict_loading)
        MemoryCopyKey.VERDICT_FAILED -> CopyEntry.Text(R.string.memory_copy_verdict_failed)
        MemoryCopyKey.VERDICT_DANGER -> CopyEntry.Plural(R.plurals.memory_copy_verdict_danger)
        MemoryCopyKey.VERDICT_REVIEW -> CopyEntry.Text(R.string.memory_copy_verdict_review)
        MemoryCopyKey.VERDICT_REDUCED -> CopyEntry.Text(R.string.memory_copy_verdict_reduced)
        MemoryCopyKey.VERDICT_CLEAN -> CopyEntry.Text(R.string.memory_copy_verdict_clean)
        MemoryCopyKey.SUMMARY_LOADING -> CopyEntry.Text(R.string.memory_copy_summary_loading)
        MemoryCopyKey.SUMMARY_FAILED_FALLBACK -> CopyEntry.Text(R.string.memory_copy_summary_failed_fallback)
        MemoryCopyKey.SUMMARY_FAILED_NATIVE_SNAPSHOT -> CopyEntry.Text(R.string.memory_copy_summary_failed_native_snapshot)
        MemoryCopyKey.SUMMARY_FAILED_NATIVE_SNAPSHOT_DETAIL -> CopyEntry.Text(R.string.memory_copy_summary_failed_native_snapshot_detail)
        MemoryCopyKey.SUMMARY_DANGER -> CopyEntry.Text(R.string.memory_copy_summary_danger)
        MemoryCopyKey.SUMMARY_REVIEW -> CopyEntry.Text(R.string.memory_copy_summary_review)
        MemoryCopyKey.SUMMARY_REDUCED -> CopyEntry.Text(R.string.memory_copy_summary_reduced)
        MemoryCopyKey.SUMMARY_CLEAN -> CopyEntry.Text(R.string.memory_copy_summary_clean)
        MemoryCopyKey.VALUE_PENDING -> CopyEntry.Text(R.string.memory_copy_value_pending)
        MemoryCopyKey.VALUE_ERROR -> CopyEntry.Text(R.string.memory_copy_value_error)
        MemoryCopyKey.VALUE_NOT_AVAILABLE -> CopyEntry.Text(R.string.memory_copy_value_not_available)
        MemoryCopyKey.VALUE_CLEAN -> CopyEntry.Text(R.string.memory_copy_value_clean)
        MemoryCopyKey.VALUE_UNAVAILABLE -> CopyEntry.Text(R.string.memory_copy_value_unavailable)
        MemoryCopyKey.VALUE_LOADED -> CopyEntry.Text(R.string.memory_copy_value_loaded)
        MemoryCopyKey.VALUE_COUNT -> CopyEntry.Text(R.string.memory_copy_value_count)
        MemoryCopyKey.VALUE_MISMATCH -> CopyEntry.Text(R.string.memory_copy_value_mismatch)
        MemoryCopyKey.VALUE_CRITICAL -> CopyEntry.Text(R.string.memory_copy_value_critical)
        MemoryCopyKey.VALUE_HIGH -> CopyEntry.Text(R.string.memory_copy_value_high)
        MemoryCopyKey.VALUE_REVIEW -> CopyEntry.Text(R.string.memory_copy_value_review)
        MemoryCopyKey.VALUE_LOW -> CopyEntry.Text(R.string.memory_copy_value_low)
        MemoryCopyKey.FACT_HOOKS -> CopyEntry.Text(R.string.memory_copy_fact_hooks)
        MemoryCopyKey.FACT_RUNTIME -> CopyEntry.Text(R.string.memory_copy_fact_runtime)
        MemoryCopyKey.SECTION_INTEGRITY -> CopyEntry.Text(R.string.memory_copy_section_integrity)
        MemoryCopyKey.SECTION_HOOKS -> CopyEntry.Text(R.string.memory_copy_section_hooks)
        MemoryCopyKey.SECTION_MAPPINGS -> CopyEntry.Text(R.string.memory_copy_section_mappings)
        MemoryCopyKey.SECTION_LOADER -> CopyEntry.Text(R.string.memory_copy_section_loader)
        MemoryCopyKey.SECTION_IMPACT -> CopyEntry.Text(R.string.memory_copy_section_impact)
        MemoryCopyKey.SECTION_METHODS -> CopyEntry.Text(R.string.memory_copy_section_methods)
        MemoryCopyKey.SECTION_SCAN -> CopyEntry.Text(R.string.memory_copy_section_scan)
        MemoryCopyKey.ROW_HOOKS -> CopyEntry.Text(R.string.memory_copy_row_hooks)
        MemoryCopyKey.ROW_MAPPINGS -> CopyEntry.Text(R.string.memory_copy_row_mappings)
        MemoryCopyKey.ROW_LOADER -> CopyEntry.Text(R.string.memory_copy_row_loader)
        MemoryCopyKey.SLICE_CLEAN_DETAIL -> CopyEntry.Text(R.string.memory_copy_slice_clean_detail)
        MemoryCopyKey.SLICE_UNAVAILABLE_DETAIL -> CopyEntry.Text(R.string.memory_copy_slice_unavailable_detail)
        MemoryCopyKey.IMPACT_GATHERING -> CopyEntry.Text(R.string.memory_copy_impact_gathering)
        MemoryCopyKey.IMPACT_FAILED_FALLBACK -> CopyEntry.Text(R.string.memory_copy_impact_failed_fallback)
        MemoryCopyKey.IMPACT_FAILED_NATIVE_SNAPSHOT -> CopyEntry.Text(R.string.memory_copy_impact_failed_native_snapshot)
        MemoryCopyKey.IMPACT_FAILED_NATIVE_SNAPSHOT_DETAIL -> CopyEntry.Text(R.string.memory_copy_impact_failed_native_snapshot_detail)
        MemoryCopyKey.IMPACT_DANGER_DIRECT -> CopyEntry.Text(R.string.memory_copy_impact_danger_direct)
        MemoryCopyKey.IMPACT_DANGER_SCOPE -> CopyEntry.Text(R.string.memory_copy_impact_danger_scope)
        MemoryCopyKey.IMPACT_REVIEW_WEAKER -> CopyEntry.Text(R.string.memory_copy_impact_review_weaker)
        MemoryCopyKey.IMPACT_REVIEW_HYGIENE -> CopyEntry.Text(R.string.memory_copy_impact_review_hygiene)
        MemoryCopyKey.IMPACT_CLEAN_DIRECT -> CopyEntry.Text(R.string.memory_copy_impact_clean_direct)
        MemoryCopyKey.IMPACT_CLEAN_UNAVAILABLE -> CopyEntry.Text(R.string.memory_copy_impact_clean_unavailable)
        MemoryCopyKey.IMPACT_CLEAN_SCOPE -> CopyEntry.Text(R.string.memory_copy_impact_clean_scope)
        MemoryCopyKey.METHOD_GOT_PLT_RESOLUTION -> CopyEntry.Text(R.string.memory_copy_method_got_plt_resolution)
        MemoryCopyKey.METHOD_ENTRY_PROLOGUE -> CopyEntry.Text(R.string.memory_copy_method_entry_prologue)
        MemoryCopyKey.METHOD_ELF_TEXT_CRC -> CopyEntry.Text(R.string.memory_copy_method_elf_text_crc)
        MemoryCopyKey.METHOD_CROSS_SEGMENT_JUMPS -> CopyEntry.Text(R.string.memory_copy_method_cross_segment_jumps)
        MemoryCopyKey.METHOD_MAPS_SMAPS -> CopyEntry.Text(R.string.memory_copy_method_maps_smaps)
        MemoryCopyKey.METHOD_FD_BACKED_CODE -> CopyEntry.Text(R.string.memory_copy_method_fd_backed_code)
        MemoryCopyKey.METHOD_SIGNAL_HANDLERS -> CopyEntry.Text(R.string.memory_copy_method_signal_handlers)
        MemoryCopyKey.METHOD_LOADER_VISIBILITY -> CopyEntry.Text(R.string.memory_copy_method_loader_visibility)
        MemoryCopyKey.METHOD_JNI_TABLES -> CopyEntry.Text(R.string.memory_copy_method_jni_tables)
        MemoryCopyKey.METHOD_DETAIL_GOT_PLT_RESOLUTION -> CopyEntry.Text(R.string.memory_copy_method_detail_got_plt_resolution)
        MemoryCopyKey.METHOD_DETAIL_ENTRY_PROLOGUE -> CopyEntry.Text(R.string.memory_copy_method_detail_entry_prologue)
        MemoryCopyKey.METHOD_DETAIL_ELF_TEXT_CRC -> CopyEntry.Text(R.string.memory_copy_method_detail_elf_text_crc)
        MemoryCopyKey.METHOD_DETAIL_CROSS_SEGMENT_JUMPS -> CopyEntry.Text(R.string.memory_copy_method_detail_cross_segment_jumps)
        MemoryCopyKey.METHOD_DETAIL_MAPS_SMAPS -> CopyEntry.Text(R.string.memory_copy_method_detail_maps_smaps)
        MemoryCopyKey.METHOD_DETAIL_FD_BACKED_CODE -> CopyEntry.Text(R.string.memory_copy_method_detail_fd_backed_code)
        MemoryCopyKey.METHOD_DETAIL_SIGNAL_HANDLERS -> CopyEntry.Text(R.string.memory_copy_method_detail_signal_handlers)
        MemoryCopyKey.METHOD_DETAIL_LOADER_VISIBILITY -> CopyEntry.Text(R.string.memory_copy_method_detail_loader_visibility)
        MemoryCopyKey.METHOD_DETAIL_LOADER_VISIBILITY_NO_VDSO -> CopyEntry.Text(R.string.memory_copy_method_detail_loader_visibility_no_vdso)
        MemoryCopyKey.METHOD_DETAIL_JNI_TABLES_UNAVAILABLE -> CopyEntry.Text(R.string.memory_copy_method_detail_jni_tables_unavailable)
        MemoryCopyKey.SUMMARY_VALUE_HOOK_LIKE -> CopyEntry.Text(R.string.memory_copy_summary_value_hook_like)
        MemoryCopyKey.SUMMARY_VALUE_JUMP_ENTRY -> CopyEntry.Text(R.string.memory_copy_summary_value_jump_entry)
        MemoryCopyKey.SUMMARY_VALUE_UNSUPPORTED_ABI -> CopyEntry.Text(R.string.memory_copy_summary_value_unsupported_abi)
        MemoryCopyKey.SUMMARY_VALUE_EXTERNAL_MISMATCH -> CopyEntry.Text(R.string.memory_copy_summary_value_external_mismatch)
        MemoryCopyKey.SUMMARY_VALUE_CRC_MISMATCH -> CopyEntry.Text(R.string.memory_copy_summary_value_crc_mismatch)
        MemoryCopyKey.SUMMARY_VALUE_CHECKED_UNVERIFIED -> CopyEntry.Text(R.string.memory_copy_summary_value_checked_unverified)
        MemoryCopyKey.SUMMARY_VALUE_EXT_VERIFIED -> CopyEntry.Text(R.string.memory_copy_summary_value_ext_verified)
        MemoryCopyKey.SUMMARY_VALUE_IN_PROC_CLEAN -> CopyEntry.Text(R.string.memory_copy_summary_value_in_proc_clean)
        MemoryCopyKey.PLURAL_HITS -> CopyEntry.Plural(R.plurals.memory_copy_plural_hits)
        MemoryCopyKey.PLURAL_SLABS -> CopyEntry.Plural(R.plurals.memory_copy_plural_slabs)
        MemoryCopyKey.SUMMARY_VALUE_ANOMALY -> CopyEntry.Text(R.string.memory_copy_summary_value_anomaly)
        MemoryCopyKey.SUMMARY_VALUE_OBSERVATION_PARTIAL -> CopyEntry.Text(R.string.memory_copy_summary_value_observation_partial)
        MemoryCopyKey.SUMMARY_VALUE_SUSPICIOUS -> CopyEntry.Text(R.string.memory_copy_summary_value_suspicious)
        MemoryCopyKey.SUMMARY_VALUE_OBSERVATION -> CopyEntry.Text(R.string.memory_copy_summary_value_observation)
        MemoryCopyKey.VALUE_UNSUPPORTED -> CopyEntry.Text(R.string.memory_copy_value_unsupported)
        MemoryCopyKey.VALUE_TAMPERED -> CopyEntry.Text(R.string.memory_copy_value_tampered)
        MemoryCopyKey.VALUE_VERIFIED -> CopyEntry.Text(R.string.memory_copy_value_verified)
        MemoryCopyKey.VALUE_IN_PROCESS -> CopyEntry.Text(R.string.memory_copy_value_in_process)
        MemoryCopyKey.VALUE_PARTIAL -> CopyEntry.Text(R.string.memory_copy_value_partial)
        MemoryCopyKey.VALUE_CLEAN_COUNT -> CopyEntry.Text(R.string.memory_copy_value_clean_count)
        MemoryCopyKey.SCAN_DANGER_FINDINGS -> CopyEntry.Text(R.string.memory_copy_scan_danger_findings)
        MemoryCopyKey.SCAN_REVIEW_FINDINGS -> CopyEntry.Text(R.string.memory_copy_scan_review_findings)
        MemoryCopyKey.SCAN_MODIFIED_FUNCTIONS -> CopyEntry.Text(R.string.memory_copy_scan_modified_functions)
        MemoryCopyKey.SCAN_ELF_TEXT_SEGMENTS -> CopyEntry.Text(R.string.memory_copy_scan_elf_text_segments)
        MemoryCopyKey.SCAN_NATIVE_LIBRARY -> CopyEntry.Text(R.string.memory_copy_scan_native_library)
        MemoryCopyKey.SCAN_ELF_TEXT_UNVERIFIED -> CopyEntry.Text(R.string.memory_copy_scan_elf_text_unverified)
        MemoryCopyKey.SCAN_ELF_TEXT_PROCESS_VM -> CopyEntry.Text(R.string.memory_copy_scan_elf_text_process_vm)
        MemoryCopyKey.SCAN_ELF_TEXT_IN_PROC -> CopyEntry.Text(R.string.memory_copy_scan_elf_text_in_proc)
        MemoryCopyKey.METRIC_EXTERNAL_PROCESS_VIEW -> CopyEntry.Text(R.string.memory_copy_metric_external_process_view)
        MemoryCopyKey.METRIC_ARM64_JUMP_SCAN -> CopyEntry.Text(R.string.memory_copy_metric_arm64_jump_scan)
        MemoryCopyKey.METRIC_ANON_TRAMPOLINE_SLABS -> CopyEntry.Text(R.string.memory_copy_metric_anon_trampoline_slabs)
        MemoryCopyKey.ALERT_EXTERNAL_TITLE -> CopyEntry.Text(R.string.memory_copy_alert_external_title)
        MemoryCopyKey.ALERT_EXTERNAL_DETAIL -> CopyEntry.Text(R.string.memory_copy_alert_external_detail)
        MemoryCopyKey.ALERT_JUMP_TITLE -> CopyEntry.Text(R.string.memory_copy_alert_jump_title)
        MemoryCopyKey.ALERT_JUMP_DETAIL -> CopyEntry.Plural(R.plurals.memory_copy_alert_jump_detail)
        MemoryCopyKey.ALERT_ELF_TITLE -> CopyEntry.Text(R.string.memory_copy_alert_elf_title)
        MemoryCopyKey.ALERT_ELF_DETAIL -> CopyEntry.Text(R.string.memory_copy_alert_elf_detail)
        MemoryCopyKey.ALERT_SLAB_TITLE -> CopyEntry.Plural(R.plurals.memory_copy_alert_slab_title)
        MemoryCopyKey.ALERT_SLAB_DETAIL -> CopyEntry.Plural(R.plurals.memory_copy_alert_slab_detail)
        MemoryCopyKey.REGION_CORE_SYSTEM_ELF -> CopyEntry.Text(R.string.memory_copy_region_core_system_elf)
        MemoryCopyKey.REGION_TRAMPOLINE_SLAB -> CopyEntry.Text(R.string.memory_copy_region_trampoline_slab)
        MemoryCopyKey.REGION_JIT_CODE_CACHE -> CopyEntry.Text(R.string.memory_copy_region_jit_code_cache)
        MemoryCopyKey.REGION_FD_OR_MEMFD_EXEC -> CopyEntry.Text(R.string.memory_copy_region_fd_or_memfd_exec)
        MemoryCopyKey.REGION_TITLE_ANONYMOUS_RX -> CopyEntry.Text(R.string.memory_copy_region_title_anonymous_rx)
        MemoryCopyKey.INSPECTOR_ACTION -> CopyEntry.Text(R.string.memory_copy_inspector_action)
        MemoryCopyKey.INSPECTOR_TITLE -> CopyEntry.Text(R.string.memory_copy_inspector_title)
        MemoryCopyKey.INSPECTOR_SUMMARY -> CopyEntry.Text(R.string.memory_copy_inspector_summary)
        MemoryCopyKey.INSPECTOR_CLOSE -> CopyEntry.Text(R.string.memory_copy_inspector_close)
        MemoryCopyKey.INSPECTOR_OVERVIEW -> CopyEntry.Text(R.string.memory_copy_inspector_overview)
        MemoryCopyKey.INSPECTOR_CHECKED_ELFS -> CopyEntry.Text(R.string.memory_copy_inspector_checked_elfs)
        MemoryCopyKey.INSPECTOR_JUMP_HITS -> CopyEntry.Text(R.string.memory_copy_inspector_jump_hits)
        MemoryCopyKey.INSPECTOR_ANON_SLABS -> CopyEntry.Text(R.string.memory_copy_inspector_anon_slabs)
        MemoryCopyKey.INSPECTOR_JIT_CACHES -> CopyEntry.Text(R.string.memory_copy_inspector_jit_caches)
        MemoryCopyKey.INSPECTOR_EMPTY_TITLE -> CopyEntry.Text(R.string.memory_copy_inspector_empty_title)
        MemoryCopyKey.INSPECTOR_EMPTY_SUMMARY -> CopyEntry.Text(R.string.memory_copy_inspector_empty_summary)
    }
}

/** Binds every memory copy key, including runtime card copy and native finding copy. */
val MemoryCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.merge(listOf(MemoryRuntimeCopyCatalog, MemoryNativeCopyCatalog))
