/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.lsposed.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.LSPosedUiCopyKey
import com.eltavine.duckdetector.features.lsposed.ui.R

/**
 * Binds runtime diagnostic text. Kept out of [LSPosedBaseCopyCatalog] so both files stay small
 * enough to audit; the public catalog is their concatenation.
 */
internal val LSPosedRuntimeCopyCatalog: AndroidCopyCatalog = AndroidCopyCatalog.from(
    LSPosedRuntimeCopyKey.entries.map(::LSPosedUiCopyKey),
) { uiKey ->
    when (val key = uiKey.key as LSPosedRuntimeCopyKey) {
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPOSED -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_lsposed)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_ORG_LSPOSED -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_org_lsposed)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LIBXPOSED -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_libxposed)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_XPOSEDBRIDGE -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_xposedbridge)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_XPOSED_API -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_xposed_api)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPLANT -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_lsplant)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPD_DEX -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_lspd_dex)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPD_SO -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_lspd_so)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LIBLSPD -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_liblspd)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_EDXPOSED -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_edxposed)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LIBEDXP -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_libedxp)
        LSPosedRuntimeCopyKey.RT_NATIVE_MAPS_LSPATCH -> CopyEntry.Text(R.string.lsposed_copy_rt_native_maps_lspatch)
        LSPosedRuntimeCopyKey.RT_NATIVE_HEAP_RESIDUAL -> CopyEntry.Text(R.string.lsposed_copy_rt_native_heap_residual)
        LSPosedRuntimeCopyKey.RT_NATIVE_ART_ABOVE_BASELINE -> CopyEntry.Text(R.string.lsposed_copy_rt_native_art_above_baseline)
        LSPosedRuntimeCopyKey.RT_HEAP_STATUS_CAPTURED -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_status_captured)
        LSPosedRuntimeCopyKey.RT_HEAP_STATUS_NOT_CAPTURED -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_status_not_captured)
        LSPosedRuntimeCopyKey.RT_HEAP_STATUS_INCOMPLETE -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_status_incomplete)
        LSPosedRuntimeCopyKey.RT_HEAP_LABEL_RUNTIME_SCAN -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_label_runtime_scan)
        LSPosedRuntimeCopyKey.RT_HEAP_LABEL_EARLY_CAPTURE -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_label_early_capture)
        LSPosedRuntimeCopyKey.RT_HEAP_LABEL_PHASE -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_label_phase)
        LSPosedRuntimeCopyKey.RT_HEAP_SAMPLE -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_sample)
        LSPosedRuntimeCopyKey.RT_HEAP_SAMPLE_WITH_EVIDENCE -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_sample_with_evidence)
        LSPosedRuntimeCopyKey.RT_HEAP_COVERAGE -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_coverage)
        LSPosedRuntimeCopyKey.RT_HEAP_COVERAGE_COMPLETE -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_coverage_complete)
        LSPosedRuntimeCopyKey.RT_HEAP_COVERAGE_LIMITED -> CopyEntry.Text(R.string.lsposed_copy_rt_heap_coverage_limited)
        LSPosedRuntimeCopyKey.RT_CLASSLOADER_CHAIN_SUMMARY -> CopyEntry.Text(R.string.lsposed_copy_rt_classloader_chain_summary)
        LSPosedRuntimeCopyKey.RT_CLASSLOADER_PARENT_PRESENT -> CopyEntry.Text(R.string.lsposed_copy_rt_classloader_parent_present)
        LSPosedRuntimeCopyKey.RT_CLASSLOADER_PARENT_ROOT -> CopyEntry.Text(R.string.lsposed_copy_rt_classloader_parent_root)
        LSPosedRuntimeCopyKey.RT_BRIDGE_FIELD_DETAIL -> CopyEntry.Text(R.string.lsposed_copy_rt_bridge_field_detail)
        LSPosedRuntimeCopyKey.RT_ENV_NAME_DETAIL -> CopyEntry.Text(R.string.lsposed_copy_rt_env_name_detail)
        LSPosedRuntimeCopyKey.RT_ENV_VALUE_DETAIL -> CopyEntry.Text(R.string.lsposed_copy_rt_env_value_detail)
        LSPosedRuntimeCopyKey.RT_ENV_MIXED_DETAIL -> CopyEntry.Text(R.string.lsposed_copy_rt_env_mixed_detail)
        LSPosedRuntimeCopyKey.RT_PACKAGE_METADATA_DETAIL -> CopyEntry.Text(R.string.lsposed_copy_rt_package_metadata_detail)
        LSPosedRuntimeCopyKey.RT_RUNTIME_ARTIFACTS_FAILURE -> CopyEntry.Text(R.string.lsposed_copy_rt_runtime_artifacts_failure)
        LSPosedRuntimeCopyKey.RT_LOGCAT_FAILURE -> CopyEntry.Text(R.string.lsposed_copy_rt_logcat_failure)
        LSPosedRuntimeCopyKey.RT_TIMING_DETAIL -> CopyEntry.Text(R.string.lsposed_copy_rt_timing_detail)
        LSPosedRuntimeCopyKey.RT_TIMING_REUSED -> CopyEntry.Text(R.string.lsposed_copy_rt_timing_reused)
        LSPosedRuntimeCopyKey.RT_TIMING_PENDING -> CopyEntry.Text(R.string.lsposed_copy_rt_timing_pending)
        LSPosedRuntimeCopyKey.RT_TIMING_TARGET -> CopyEntry.Text(R.string.lsposed_copy_rt_timing_target)
        LSPosedRuntimeCopyKey.RT_TIMING_TARGETS -> CopyEntry.Text(R.string.lsposed_copy_rt_timing_targets)
        LSPosedRuntimeCopyKey.RT_RULE_ALLOWED -> CopyEntry.Text(R.string.lsposed_copy_rt_rule_allowed)
        LSPosedRuntimeCopyKey.RT_RULE_DENIED -> CopyEntry.Text(R.string.lsposed_copy_rt_rule_denied)
        LSPosedRuntimeCopyKey.RT_RULE_UNKNOWN -> CopyEntry.Text(R.string.lsposed_copy_rt_rule_unknown)
        LSPosedRuntimeCopyKey.RT_YES -> CopyEntry.Text(R.string.lsposed_copy_rt_yes)
        LSPosedRuntimeCopyKey.RT_NO -> CopyEntry.Text(R.string.lsposed_copy_rt_no)
        LSPosedRuntimeCopyKey.RT_PASSED -> CopyEntry.Text(R.string.lsposed_copy_rt_passed)
        LSPosedRuntimeCopyKey.RT_FAILED -> CopyEntry.Text(R.string.lsposed_copy_rt_failed)
        LSPosedRuntimeCopyKey.RT_STABLE -> CopyEntry.Text(R.string.lsposed_copy_rt_stable)
        LSPosedRuntimeCopyKey.RT_UNSTABLE -> CopyEntry.Text(R.string.lsposed_copy_rt_unstable)
        LSPosedRuntimeCopyKey.RT_DIRTY_DETAIL -> CopyEntry.Text(R.string.lsposed_copy_rt_dirty_detail)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_NO_RULES -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_no_rules)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_UNREADABLE -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_unreadable)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_CLEAN_SUMMARY -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_clean_summary)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_MISMATCH_SUMMARY -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_mismatch_summary)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_DETAIL_COMBINED -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_detail_combined)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_READPROC_UNKNOWN -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_readproc_unknown)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_READPROC_PRESENT -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_readproc_present)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_READPROC_MISSING -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_readproc_missing)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_GROUP_UNAVAILABLE -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_group_unavailable)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_GROUP_NOT_ISOLATED -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_group_not_isolated)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_GROUP_PARENT_MISMATCH -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_group_parent_mismatch)
        LSPosedRuntimeCopyKey.RT_ZYGOTE_GROUP_GROUPS_UNREADABLE -> CopyEntry.Text(R.string.lsposed_copy_rt_zygote_group_groups_unreadable)
        LSPosedRuntimeCopyKey.RT_STARTUP_DETAIL -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_detail)
        LSPosedRuntimeCopyKey.RT_STARTUP_UNSUPPORTED -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_unsupported)
        LSPosedRuntimeCopyKey.RT_STARTUP_COUNTERS -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_counters)
        LSPosedRuntimeCopyKey.RT_STARTUP_MEDIAN -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_median)
        LSPosedRuntimeCopyKey.RT_STARTUP_INCOMPLETE -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_incomplete)
        LSPosedRuntimeCopyKey.RT_STARTUP_NO_REFERENCE -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_no_reference)
        LSPosedRuntimeCopyKey.RT_STARTUP_CLOSING_NOTE -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_closing_note)
        LSPosedRuntimeCopyKey.RT_STARTUP_SCORE -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_score)
        LSPosedRuntimeCopyKey.RT_STARTUP_UNSUPPORTED_SUMMARY -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_unsupported_summary)
        LSPosedRuntimeCopyKey.RT_STARTUP_UNAVAILABLE_SUMMARY -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_unavailable_summary)
        LSPosedRuntimeCopyKey.RT_STARTUP_NO_MATCH_REFERENCE_SUMMARY -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_no_match_reference_summary)
        LSPosedRuntimeCopyKey.RT_STARTUP_INCONCLUSIVE_SUMMARY -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_inconclusive_summary)
        LSPosedRuntimeCopyKey.RT_STARTUP_NO_MATCH_SUMMARY -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_no_match_summary)
        LSPosedRuntimeCopyKey.RT_STARTUP_REVIEW_SUMMARY -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_review_summary)
        LSPosedRuntimeCopyKey.RT_STARTUP_SIGNAL_DETAIL -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_signal_detail)
        LSPosedRuntimeCopyKey.RT_STARTUP_SIGNAL_VALUE -> CopyEntry.Text(R.string.lsposed_copy_rt_startup_signal_value)
        LSPosedRuntimeCopyKey.RT_CARRIER_OK -> CopyEntry.Text(R.string.lsposed_copy_rt_carrier_ok)
        LSPosedRuntimeCopyKey.RT_CARRIER_UNTRUSTED -> CopyEntry.Text(R.string.lsposed_copy_rt_carrier_untrusted)
        LSPosedRuntimeCopyKey.RT_TRACK_TRUSTED -> CopyEntry.Text(R.string.lsposed_copy_rt_track_trusted)
        LSPosedRuntimeCopyKey.RT_TRACK_UNTRUSTED -> CopyEntry.Text(R.string.lsposed_copy_rt_track_untrusted)
        LSPosedRuntimeCopyKey.RT_TRACK_UNAVAILABLE -> CopyEntry.Text(R.string.lsposed_copy_rt_track_unavailable)
        LSPosedRuntimeCopyKey.RT_DIRTY_TRACK -> CopyEntry.Text(R.string.lsposed_copy_rt_dirty_track)
        LSPosedRuntimeCopyKey.RT_DIRTY_NOTES -> CopyEntry.Text(R.string.lsposed_copy_rt_dirty_notes)
        LSPosedRuntimeCopyKey.RT_DIRTY_FAILURE -> CopyEntry.Text(R.string.lsposed_copy_rt_dirty_failure)
        LSPosedRuntimeCopyKey.RT_DIRTY_NOTES_BLOCK -> CopyEntry.Text(R.string.lsposed_copy_rt_dirty_notes_block)
        LSPosedRuntimeCopyKey.RT_DIRTY_APPEND -> CopyEntry.Text(R.string.lsposed_copy_rt_dirty_append)
    }
}

/** Every LSPosed copy key, static chrome and runtime diagnostics alike. */
val LSPosedCopyCatalog: AndroidCopyCatalog = LSPosedBaseCopyCatalog + LSPosedRuntimeCopyCatalog
