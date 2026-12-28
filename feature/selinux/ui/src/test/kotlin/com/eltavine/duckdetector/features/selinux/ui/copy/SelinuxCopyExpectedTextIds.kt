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

package com.eltavine.duckdetector.features.selinux.ui.copy

import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxAvcCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxHeadlineCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxImpactCopyKey
import com.eltavine.duckdetector.features.selinux.ui.R

internal fun expectedAvcId(key: SelinuxAvcCopyKey): Int = when (key) {
    SelinuxAvcCopyKey.EXPLANATION_ONE_TWO -> R.string.selinux_copy_explanation_one_two
    SelinuxAvcCopyKey.EXPLANATION_TWO_TWO -> R.string.selinux_copy_explanation_two_two
    SelinuxAvcCopyKey.EXPLANATION_ONE_ONE -> R.string.selinux_copy_explanation_one_one
    SelinuxAvcCopyKey.EXPLANATION_UNCLASSIFIED -> R.string.selinux_copy_explanation_unclassified
    SelinuxAvcCopyKey.EXPLANATION_TIMING_ONLY -> R.string.selinux_copy_explanation_timing_only
    SelinuxAvcCopyKey.EXPLANATION_PERMISSION_LIMITED -> R.string.selinux_copy_explanation_permission_limited
    SelinuxAvcCopyKey.EXPLANATION_UNSUPPORTED -> R.string.selinux_copy_explanation_unsupported
    SelinuxAvcCopyKey.EXPLANATION_INCONCLUSIVE -> R.string.selinux_copy_explanation_inconclusive
    SelinuxAvcCopyKey.EXPLANATION_UNAVAILABLE -> R.string.selinux_copy_explanation_unavailable
    SelinuxAvcCopyKey.EXPLANATION_NOT_COLLECTED -> R.string.selinux_copy_explanation_not_collected
    SelinuxAvcCopyKey.ROW_COLLECTION_FAILED -> R.string.selinux_copy_avc_collection_failed
    SelinuxAvcCopyKey.ROW_RETAINED -> R.string.selinux_copy_row_retained
    SelinuxAvcCopyKey.ROW_STEP -> R.string.selinux_copy_row_step
    SelinuxAvcCopyKey.ROW_UNEXPECTED_WRITE -> R.string.selinux_copy_row_unexpected_write
    SelinuxAvcCopyKey.ROW_IDENTITY_CHANGED -> R.string.selinux_copy_row_identity_changed
    SelinuxAvcCopyKey.ROW_CPU -> R.string.selinux_copy_row_cpu
    SelinuxAvcCopyKey.ROW_ROUNDS -> R.string.selinux_copy_row_rounds
    SelinuxAvcCopyKey.ROW_RATE_A -> R.string.selinux_copy_row_rate_a
    SelinuxAvcCopyKey.ROW_RATE_B -> R.string.selinux_copy_row_rate_b
    SelinuxAvcCopyKey.ROW_TIMING -> R.string.selinux_copy_row_timing
    SelinuxAvcCopyKey.ROW_TIMING_NOTE -> R.string.selinux_copy_row_timing_note
}

internal fun expectedCommonId(key: SelinuxCommonCopyKey): Int = when (key) {
    SelinuxCommonCopyKey.ORACLE_CONTEXT_VALIDITY -> R.string.selinux_copy_oracle_context_validity
    SelinuxCommonCopyKey.ORACLE_KSU_CONTEXT_TIMING -> R.string.selinux_copy_oracle_ksu_context_timing
    SelinuxCommonCopyKey.ORACLE_XXKSU_FD_REUSE -> R.string.selinux_copy_oracle_xxksu_fd_reuse
    SelinuxCommonCopyKey.ORACLE_XXKSU_ACCESS_TAIL -> R.string.selinux_copy_oracle_xxksu_access_tail
    SelinuxCommonCopyKey.ORACLE_XXKSU_CONTEXT_NUL -> R.string.selinux_copy_oracle_xxksu_context_nul
    SelinuxCommonCopyKey.ORACLE_KSU_PROC_ATTR_TIMING -> R.string.selinux_copy_oracle_ksu_proc_attr_timing
    SelinuxCommonCopyKey.ORACLE_SOCKET_CONTEXT -> R.string.selinux_copy_oracle_socket_context
    SelinuxCommonCopyKey.ORACLE_PROC_ATTR_CURRENT_WRITE -> R.string.selinux_copy_oracle_proc_attr_current_write
    SelinuxCommonCopyKey.ORACLE_POLICYLOAD_SEQNO -> R.string.selinux_copy_oracle_policyload_seqno
    SelinuxCommonCopyKey.ORACLE_DIRTY_SEPOLICY_RAW -> R.string.selinux_copy_oracle_dirty_sepolicy_raw
    SelinuxCommonCopyKey.ORACLE_SIDTAB_CONSISTENCY -> R.string.selinux_copy_oracle_sidtab_consistency
    SelinuxCommonCopyKey.ORACLE_ATTR_CURRENT_TIMING -> R.string.selinux_copy_oracle_attr_current_timing
    SelinuxCommonCopyKey.ORACLE_APP_ZYGOTE_AVC_LOOKUPS -> R.string.selinux_copy_oracle_app_zygote_avc_lookups
    SelinuxCommonCopyKey.ORACLE_STATUS_MMAP_ABI -> R.string.selinux_copy_oracle_status_mmap_abi
    SelinuxCommonCopyKey.ORACLE_APP_ZYGOTE_ATTR_TIMING -> R.string.selinux_copy_oracle_app_zygote_attr_timing
    SelinuxCommonCopyKey.ORACLE_APP_ZYGOTE_MOUNT -> R.string.selinux_copy_oracle_app_zygote_mount
    SelinuxCommonCopyKey.VALUE_SCANNING -> R.string.selinux_copy_value_scanning
    SelinuxCommonCopyKey.VALUE_FAILED -> R.string.selinux_copy_value_failed
    SelinuxCommonCopyKey.VALUE_ENFORCING -> R.string.selinux_copy_value_enforcing
    SelinuxCommonCopyKey.VALUE_ENFORCING_PARADOX -> R.string.selinux_copy_value_enforcing_paradox
    SelinuxCommonCopyKey.VALUE_PERMISSIVE -> R.string.selinux_copy_value_permissive
    SelinuxCommonCopyKey.VALUE_DISABLED -> R.string.selinux_copy_value_disabled
    SelinuxCommonCopyKey.VALUE_UNKNOWN -> R.string.selinux_copy_value_unknown
    SelinuxCommonCopyKey.VALUE_PENDING -> R.string.selinux_copy_value_pending
    SelinuxCommonCopyKey.VALUE_UNAVAILABLE -> R.string.selinux_copy_value_unavailable
    SelinuxCommonCopyKey.VALUE_INCONCLUSIVE -> R.string.selinux_copy_value_inconclusive
    SelinuxCommonCopyKey.VALUE_ALLOWED -> R.string.selinux_copy_value_allowed
    SelinuxCommonCopyKey.VALUE_DENIED -> R.string.selinux_copy_value_denied
    SelinuxCommonCopyKey.VALUE_SKIPPED -> R.string.selinux_copy_value_skipped
    SelinuxCommonCopyKey.VALUE_NONE -> R.string.selinux_copy_value_none
    SelinuxCommonCopyKey.VALUE_READABLE -> R.string.selinux_copy_value_readable
    SelinuxCommonCopyKey.VALUE_NOT_OBSERVABLE -> R.string.selinux_copy_value_not_observable
    SelinuxCommonCopyKey.VALUE_NOT_OBSERVED -> R.string.selinux_copy_value_not_observed
    SelinuxCommonCopyKey.VALUE_NOT_COLLECTED -> R.string.selinux_copy_value_not_collected
    SelinuxCommonCopyKey.VALUE_UNSUPPORTED -> R.string.selinux_copy_value_unsupported
    SelinuxCommonCopyKey.VALUE_PERMISSION_LIMITED -> R.string.selinux_copy_value_permission_limited
    SelinuxCommonCopyKey.VALUE_YES -> R.string.selinux_copy_value_yes
    SelinuxCommonCopyKey.VALUE_NO -> R.string.selinux_copy_value_no
    SelinuxCommonCopyKey.VALUE_MOUNTED -> R.string.selinux_copy_value_mounted
    SelinuxCommonCopyKey.VALUE_MISSING -> R.string.selinux_copy_value_missing
    SelinuxCommonCopyKey.VALUE_UNREADABLE -> R.string.selinux_copy_value_unreadable
    SelinuxCommonCopyKey.VALUE_STRONG -> R.string.selinux_copy_value_strong
    SelinuxCommonCopyKey.VALUE_MINOR_DRIFT -> R.string.selinux_copy_value_minor_drift
    SelinuxCommonCopyKey.VALUE_REVIEW -> R.string.selinux_copy_value_review
    SelinuxCommonCopyKey.VALUE_WEAK -> R.string.selinux_copy_value_weak
    SelinuxCommonCopyKey.VALUE_NO_SIGNAL -> R.string.selinux_copy_value_no_signal
    SelinuxCommonCopyKey.VALUE_RESIDUE -> R.string.selinux_copy_value_residue
    SelinuxCommonCopyKey.VALUE_EXPOSED -> R.string.selinux_copy_value_exposed
    SelinuxCommonCopyKey.VALUE_TAMPERED -> R.string.selinux_copy_value_tampered
    SelinuxCommonCopyKey.VALUE_LOGGING_ONLY -> R.string.selinux_copy_value_logging_only
    SelinuxCommonCopyKey.VALUE_NOT_RESOLVED -> R.string.selinux_copy_value_not_resolved
    SelinuxCommonCopyKey.VALUE_PARADOX_LOGIC -> R.string.selinux_copy_value_paradox_logic
    SelinuxCommonCopyKey.VALUE_DIRECT_CONFIRMATION -> R.string.selinux_copy_value_direct_confirmation
    SelinuxCommonCopyKey.VALUE_FALLBACK_INFERENCE -> R.string.selinux_copy_value_fallback_inference
    SelinuxCommonCopyKey.ABI_REQUEST_TWO_PAGE_SHARED -> R.string.selinux_copy_abi_request_two_page_shared
    SelinuxCommonCopyKey.ABI_REQUEST_OFFSET_SHARED -> R.string.selinux_copy_abi_request_offset_shared
    SelinuxCommonCopyKey.ABI_REQUEST_WRITABLE_PRIVATE -> R.string.selinux_copy_abi_request_writable_private
    SelinuxCommonCopyKey.ABI_REQUEST_MPROTECT_WRITE -> R.string.selinux_copy_abi_request_mprotect_write
    SelinuxCommonCopyKey.ABI_VERDICT_VIOLATION -> R.string.selinux_copy_abi_verdict_violation
    SelinuxCommonCopyKey.ABI_VERDICT_NO_VIOLATION -> R.string.selinux_copy_abi_verdict_no_violation
    SelinuxCommonCopyKey.ABI_VERDICT_UNAVAILABLE -> R.string.selinux_copy_abi_verdict_unavailable
    SelinuxCommonCopyKey.ABI_VERDICT_INCONCLUSIVE -> R.string.selinux_copy_abi_verdict_inconclusive
    SelinuxCommonCopyKey.CONTEXT_VERDICT_SELF_TEST_FAILED -> R.string.selinux_copy_context_verdict_self_test_failed
    SelinuxCommonCopyKey.CONTEXT_VERDICT_UNSUPPORTED -> R.string.selinux_copy_context_verdict_unsupported
    SelinuxCommonCopyKey.PROC_ATTR_VERDICT_CONTEXT_RECOGNIZED -> R.string.selinux_copy_proc_attr_verdict_context_recognized
    SelinuxCommonCopyKey.PROC_ATTR_VERDICT_NOT_RECOGNIZED -> R.string.selinux_copy_proc_attr_verdict_not_recognized
    SelinuxCommonCopyKey.PROC_ATTR_VERDICT_PERMISSION_LIMITED -> R.string.selinux_copy_proc_attr_verdict_permission_limited
    SelinuxCommonCopyKey.PROC_ATTR_VERDICT_UNSUPPORTED -> R.string.selinux_copy_proc_attr_verdict_unsupported
    SelinuxCommonCopyKey.PROC_ATTR_VERDICT_UNAVAILABLE -> R.string.selinux_copy_proc_attr_verdict_unavailable
    SelinuxCommonCopyKey.PROC_ATTR_VERDICT_INCONCLUSIVE -> R.string.selinux_copy_proc_attr_verdict_inconclusive
    SelinuxCommonCopyKey.SEQNO_STATUS_CLEAN -> R.string.selinux_copy_seqno_status_clean
    SelinuxCommonCopyKey.SEQNO_STATUS_SUSPICIOUS -> R.string.selinux_copy_seqno_status_suspicious
    SelinuxCommonCopyKey.SEQNO_STATUS_PAGE_FAULTED -> R.string.selinux_copy_seqno_status_page_faulted
    SelinuxCommonCopyKey.SEQNO_STATUS_INFO -> R.string.selinux_copy_seqno_status_info
    SelinuxCommonCopyKey.SEQNO_STATUS_UNAVAILABLE -> R.string.selinux_copy_seqno_status_unavailable
    SelinuxCommonCopyKey.RULE_VERDICT_ALLOWED -> R.string.selinux_copy_rule_verdict_allowed
    SelinuxCommonCopyKey.RULE_VERDICT_DENIED -> R.string.selinux_copy_rule_verdict_denied
    SelinuxCommonCopyKey.RULE_VERDICT_UNAVAILABLE -> R.string.selinux_copy_rule_verdict_unavailable
    SelinuxCommonCopyKey.RULE_SET_DIRTY_PREFIX -> R.string.selinux_copy_rule_set_dirty_prefix
    SelinuxCommonCopyKey.RULE_SET_POLICY_OBSERVATION_PREFIX -> R.string.selinux_copy_rule_set_policy_observation_prefix
    SelinuxCommonCopyKey.RULE_SET_DROIDSPACES_PREFIX -> R.string.selinux_copy_rule_set_droidspaces_prefix
    SelinuxCommonCopyKey.RULE_SET_MSD_PREFIX -> R.string.selinux_copy_rule_set_msd_prefix
    SelinuxCommonCopyKey.RULE_AGGREGATE_MSD_LABEL -> R.string.selinux_copy_rule_aggregate_msd_label
    SelinuxCommonCopyKey.RULE_AGGREGATE_DROIDSPACES_LABEL -> R.string.selinux_copy_rule_aggregate_droidspaces_label
    SelinuxCommonCopyKey.SIDTAB_VERDICT_NOT_OBSERVED -> R.string.selinux_copy_sidtab_verdict_not_observed
    SelinuxCommonCopyKey.SIDTAB_VERDICT_DISCREPANCY_OBSERVED -> R.string.selinux_copy_sidtab_verdict_discrepancy_observed
    SelinuxCommonCopyKey.SIDTAB_VERDICT_NOT_COLLECTED -> R.string.selinux_copy_sidtab_verdict_not_collected
    SelinuxCommonCopyKey.SIDTAB_VERDICT_UNSUPPORTED -> R.string.selinux_copy_sidtab_verdict_unsupported
    SelinuxCommonCopyKey.SIDTAB_VERDICT_PERMISSION_LIMITED -> R.string.selinux_copy_sidtab_verdict_permission_limited
    SelinuxCommonCopyKey.SIDTAB_VERDICT_UNAVAILABLE -> R.string.selinux_copy_sidtab_verdict_unavailable
    SelinuxCommonCopyKey.SIDTAB_VERDICT_INCONCLUSIVE -> R.string.selinux_copy_sidtab_verdict_inconclusive
    SelinuxCommonCopyKey.AVC_PROFILE_ONE_ONE -> R.string.selinux_copy_avc_profile_one_one
    SelinuxCommonCopyKey.AVC_PROFILE_ONE_TWO -> R.string.selinux_copy_avc_profile_one_two
    SelinuxCommonCopyKey.AVC_PROFILE_TWO_TWO -> R.string.selinux_copy_avc_profile_two_two
    SelinuxCommonCopyKey.AVC_PROFILE_UNCLASSIFIED -> R.string.selinux_copy_avc_profile_unclassified
    SelinuxCommonCopyKey.AVC_COLLECTION_NOT_COLLECTED -> R.string.selinux_copy_avc_collection_not_collected
    SelinuxCommonCopyKey.AVC_COLLECTION_COLLECTED -> R.string.selinux_copy_avc_collection_collected
    SelinuxCommonCopyKey.AVC_COLLECTION_TIMING_ONLY -> R.string.selinux_copy_avc_collection_timing_only
    SelinuxCommonCopyKey.AVC_COLLECTION_PERMISSION_LIMITED -> R.string.selinux_copy_avc_collection_permission_limited
    SelinuxCommonCopyKey.AVC_COLLECTION_UNSUPPORTED -> R.string.selinux_copy_avc_collection_unsupported
    SelinuxCommonCopyKey.AVC_COLLECTION_UNAVAILABLE -> R.string.selinux_copy_avc_collection_unavailable
    SelinuxCommonCopyKey.AVC_COLLECTION_INCONCLUSIVE -> R.string.selinux_copy_avc_collection_inconclusive
    SelinuxCommonCopyKey.TIMING_VERDICT_POSITIVE -> R.string.selinux_copy_timing_verdict_positive
    SelinuxCommonCopyKey.TIMING_VERDICT_NEGATIVE -> R.string.selinux_copy_timing_verdict_negative
    SelinuxCommonCopyKey.TIMING_VERDICT_BASELINE -> R.string.selinux_copy_timing_verdict_baseline
    SelinuxCommonCopyKey.TIMING_VERDICT_INCONCLUSIVE -> R.string.selinux_copy_timing_verdict_inconclusive
    SelinuxCommonCopyKey.TIMING_VERDICT_UNAVAILABLE -> R.string.selinux_copy_timing_verdict_unavailable
    SelinuxCommonCopyKey.JOIN_LIST -> R.string.selinux_copy_join_list
    SelinuxCommonCopyKey.ORACLE_TIOCSTI_BOUNDARY -> R.string.selinux_copy_oracle_tiocsti_boundary
    SelinuxCommonCopyKey.ORACLE_ISOLATED_APP_DATA_BOUNDARY -> R.string.selinux_copy_oracle_isolated_app_data_boundary
    SelinuxCommonCopyKey.BOUNDARY_VERDICT_DENIED_EACCES -> R.string.selinux_copy_boundary_verdict_denied_eacces
    SelinuxCommonCopyKey.BOUNDARY_VERDICT_NOT_DENIED -> R.string.selinux_copy_boundary_verdict_not_denied
    SelinuxCommonCopyKey.BOUNDARY_VERDICT_TIOCSTI_SUCCEEDED -> R.string.selinux_copy_boundary_verdict_tiocsti_succeeded
    SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_ENFORCING -> R.string.selinux_copy_boundary_verdict_allowed_enforcing
    SelinuxCommonCopyKey.BOUNDARY_VERDICT_ALLOWED_PERMISSIVE -> R.string.selinux_copy_boundary_verdict_allowed_permissive
}

internal fun expectedHeadlineId(key: SelinuxHeadlineCopyKey): Int = when (key) {
    SelinuxHeadlineCopyKey.TITLE -> R.string.selinux_copy_title
    SelinuxHeadlineCopyKey.SUBTITLE_LOADING -> R.string.selinux_copy_subtitle_loading
    SelinuxHeadlineCopyKey.SUBTITLE_FAILED -> R.string.selinux_copy_subtitle_failed
    SelinuxHeadlineCopyKey.SUBTITLE_BASE -> R.string.selinux_copy_subtitle_base
    SelinuxHeadlineCopyKey.SUBTITLE_ATTR_TIMING -> R.string.selinux_copy_subtitle_attr_timing
    SelinuxHeadlineCopyKey.SUBTITLE_AVC_COUNTERS -> R.string.selinux_copy_subtitle_avc_counters
    SelinuxHeadlineCopyKey.SUBTITLE_POLICY -> R.string.selinux_copy_subtitle_policy
    SelinuxHeadlineCopyKey.SUBTITLE_AUDIT -> R.string.selinux_copy_subtitle_audit
    SelinuxHeadlineCopyKey.VERDICT_LOADING -> R.string.selinux_copy_verdict_loading
    SelinuxHeadlineCopyKey.VERDICT_FAILED -> R.string.selinux_copy_verdict_failed
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_AUDIT_REWRITE -> R.string.selinux_copy_verdict_enforcing_audit_rewrite
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_KSU_CONTEXT -> R.string.selinux_copy_verdict_enforcing_ksu_context
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_XXKSU_FD_REUSE -> R.string.selinux_copy_verdict_enforcing_xxksu_fd_reuse
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ACCESS_TAIL -> R.string.selinux_copy_verdict_enforcing_access_tail
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_CONTEXT_NUL -> R.string.selinux_copy_verdict_enforcing_context_nul
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_SEQNO_SPLIT -> R.string.selinux_copy_verdict_enforcing_seqno_split
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ROOT_SOCKET -> R.string.selinux_copy_verdict_enforcing_root_socket
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_PRIVILEGED_SOCKET -> R.string.selinux_copy_verdict_enforcing_privileged_socket
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_PRIVILEGED_CONTEXTS -> R.string.selinux_copy_verdict_enforcing_privileged_contexts
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ATTR_TIMING -> R.string.selinux_copy_verdict_enforcing_attr_timing
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_DIRTY_SEPOLICY -> R.string.selinux_copy_verdict_enforcing_dirty_sepolicy
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_KSU_TIMING -> R.string.selinux_copy_verdict_enforcing_ksu_timing
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_DIRTY_RULE -> R.string.selinux_copy_verdict_enforcing_dirty_rule
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_UNTRUSTED_CARRIER -> R.string.selinux_copy_verdict_enforcing_untrusted_carrier
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_SIDTAB -> R.string.selinux_copy_verdict_enforcing_sidtab
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_CARRIER_FAILURE -> R.string.selinux_copy_verdict_enforcing_carrier_failure
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_UNSTABLE_ORACLE -> R.string.selinux_copy_verdict_enforcing_unstable_oracle
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_UNTRUSTED_ORACLE -> R.string.selinux_copy_verdict_enforcing_untrusted_oracle
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_CONTEXT_SPLIT -> R.string.selinux_copy_verdict_enforcing_context_split
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_AUDIT_EXPOSURE -> R.string.selinux_copy_verdict_enforcing_audit_exposure
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_WEAK_POLICY -> R.string.selinux_copy_verdict_enforcing_weak_policy
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_AUDIT_RISK -> R.string.selinux_copy_verdict_enforcing_audit_risk
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_POLICY_DRIFT -> R.string.selinux_copy_verdict_enforcing_policy_drift
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_MINOR_DRIFT -> R.string.selinux_copy_verdict_enforcing_minor_drift
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING -> R.string.selinux_copy_verdict_enforcing
    SelinuxHeadlineCopyKey.VERDICT_PERMISSIVE -> R.string.selinux_copy_verdict_permissive
    SelinuxHeadlineCopyKey.VERDICT_DISABLED -> R.string.selinux_copy_verdict_disabled
    SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_ACCESS_TAIL -> R.string.selinux_copy_verdict_unknown_access_tail
    SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_CONTEXT_NUL -> R.string.selinux_copy_verdict_unknown_context_nul
    SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_ROOT_SOCKET -> R.string.selinux_copy_verdict_unknown_root_socket
    SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_PRIVILEGED_SOCKET -> R.string.selinux_copy_verdict_unknown_privileged_socket
    SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_DIRTY_SEPOLICY -> R.string.selinux_copy_verdict_unknown_dirty_sepolicy
    SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_KSU_TIMING -> R.string.selinux_copy_verdict_unknown_ksu_timing
    SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_CARRIER_FAILURE -> R.string.selinux_copy_verdict_unknown_carrier_failure
    SelinuxHeadlineCopyKey.VERDICT_UNKNOWN -> R.string.selinux_copy_verdict_unknown
    SelinuxHeadlineCopyKey.SUMMARY_LOADING -> R.string.selinux_copy_summary_loading
    SelinuxHeadlineCopyKey.SUMMARY_FAILED_FALLBACK -> R.string.selinux_copy_summary_failed_fallback
    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_WEAK_POLICY -> R.string.selinux_copy_summary_enforcing_weak_policy
    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_POLICY_DRIFT -> R.string.selinux_copy_summary_enforcing_policy_drift
    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_MINOR_DRIFT -> R.string.selinux_copy_summary_enforcing_minor_drift
    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_SOCKET_ROOT -> R.string.selinux_copy_summary_enforcing_socket_root
    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_SOCKET_PRIVILEGED -> R.string.selinux_copy_summary_enforcing_socket_privileged
    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_ACCESS_TAIL -> R.string.selinux_copy_summary_enforcing_access_tail
    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_CONTEXT_NUL -> R.string.selinux_copy_summary_enforcing_context_nul
    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_SIDTAB -> R.string.selinux_copy_summary_enforcing_sidtab
    SelinuxHeadlineCopyKey.SUMMARY_ENFORCING_CLEAN -> R.string.selinux_copy_summary_enforcing_clean
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_SOCKET -> R.string.selinux_copy_summary_extra_socket
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_XXKSU_FD_REUSE -> R.string.selinux_copy_summary_extra_xxksu_fd_reuse
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_ACCESS_TAIL -> R.string.selinux_copy_summary_extra_access_tail
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_CONTEXT_NUL -> R.string.selinux_copy_summary_extra_context_nul
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_KSU_TIMING -> R.string.selinux_copy_summary_extra_ksu_timing
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_PARADOX -> R.string.selinux_copy_summary_extra_paradox
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_PROC_ATTR -> R.string.selinux_copy_summary_extra_proc_attr
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_SEQNO_SPLIT -> R.string.selinux_copy_summary_extra_seqno_split
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_ATTR_TIMING -> R.string.selinux_copy_summary_extra_attr_timing
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_DIRTY_COMPAT -> R.string.selinux_copy_summary_extra_dirty_compat
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_AUDIT_TAMPERED -> R.string.selinux_copy_summary_extra_audit_tampered
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_AUDIT_EXPOSED -> R.string.selinux_copy_summary_extra_audit_exposed
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_AUDIT_RESIDUE -> R.string.selinux_copy_summary_extra_audit_residue
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_AUDIT_INCONCLUSIVE -> R.string.selinux_copy_summary_extra_audit_inconclusive
    SelinuxHeadlineCopyKey.SUMMARY_CTX_KSU_PRESENT -> R.string.selinux_copy_summary_ctx_ksu_present
    SelinuxHeadlineCopyKey.SUMMARY_CTX_CLEAN -> R.string.selinux_copy_summary_ctx_clean
    SelinuxHeadlineCopyKey.SUMMARY_CTX_UNSTABLE -> R.string.selinux_copy_summary_ctx_unstable
    SelinuxHeadlineCopyKey.SUMMARY_CTX_UNTRUSTED_ORACLE -> R.string.selinux_copy_summary_ctx_untrusted_oracle
    SelinuxHeadlineCopyKey.SUMMARY_CTX_SPLIT -> R.string.selinux_copy_summary_ctx_split
    SelinuxHeadlineCopyKey.SUMMARY_CTX_UNTRUSTED_CARRIER -> R.string.selinux_copy_summary_ctx_untrusted_carrier
    SelinuxHeadlineCopyKey.SUMMARY_CTX_CARRIER_FAILURE -> R.string.selinux_copy_summary_ctx_carrier_failure
    SelinuxHeadlineCopyKey.SUMMARY_CTX_UNAVAILABLE -> R.string.selinux_copy_summary_ctx_unavailable
    SelinuxHeadlineCopyKey.SUMMARY_PERMISSIVE -> R.string.selinux_copy_summary_permissive
    SelinuxHeadlineCopyKey.SUMMARY_DISABLED -> R.string.selinux_copy_summary_disabled
    SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_SOCKET -> R.string.selinux_copy_summary_unknown_socket
    SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_ACCESS_TAIL -> R.string.selinux_copy_summary_unknown_access_tail
    SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_CONTEXT_NUL -> R.string.selinux_copy_summary_unknown_context_nul
    SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_BASE -> R.string.selinux_copy_summary_unknown_base
    SelinuxHeadlineCopyKey.FACT_MODE -> R.string.selinux_copy_fact_mode
    SelinuxHeadlineCopyKey.FACT_POLICY -> R.string.selinux_copy_fact_policy
    SelinuxHeadlineCopyKey.FACT_AUDIT -> R.string.selinux_copy_fact_audit
    SelinuxHeadlineCopyKey.FACT_CONTEXT -> R.string.selinux_copy_fact_context
    SelinuxHeadlineCopyKey.TRUSTED_RULE_VERDICT -> R.string.selinux_copy_trusted_rule_verdict
    SelinuxHeadlineCopyKey.TRUSTED_RULE_SUMMARY -> R.string.selinux_copy_trusted_rule_summary
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_TIOCSTI_BOUNDARY -> R.string.selinux_copy_verdict_enforcing_tiocsti_boundary
    SelinuxHeadlineCopyKey.VERDICT_ENFORCING_ISOLATED_BOUNDARY -> R.string.selinux_copy_verdict_enforcing_isolated_boundary
    SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_TIOCSTI_BOUNDARY -> R.string.selinux_copy_verdict_unknown_tiocsti_boundary
    SelinuxHeadlineCopyKey.VERDICT_UNKNOWN_ISOLATED_BOUNDARY -> R.string.selinux_copy_verdict_unknown_isolated_boundary
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_TIOCSTI_BOUNDARY -> R.string.selinux_copy_summary_extra_tiocsti_boundary
    SelinuxHeadlineCopyKey.SUMMARY_EXTRA_ISOLATED_BOUNDARY -> R.string.selinux_copy_summary_extra_isolated_boundary
    SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_TIOCSTI_BOUNDARY -> R.string.selinux_copy_summary_unknown_tiocsti_boundary
    SelinuxHeadlineCopyKey.SUMMARY_UNKNOWN_ISOLATED_BOUNDARY -> R.string.selinux_copy_summary_unknown_isolated_boundary
}

internal fun expectedImpactId(key: SelinuxImpactCopyKey): Int = when (key) {
    SelinuxImpactCopyKey.LOADING_GATHERING -> R.string.selinux_copy_loading_gathering
    SelinuxImpactCopyKey.FAILED_FALLBACK -> R.string.selinux_copy_failed_fallback
    SelinuxImpactCopyKey.ENFORCING_MAC_ACTIVE -> R.string.selinux_copy_enforcing_mac_active
    SelinuxImpactCopyKey.ENFORCING_VIOLATIONS_BLOCKED -> R.string.selinux_copy_enforcing_violations_blocked
    SelinuxImpactCopyKey.ENFORCING_PARADOX_POSITIVE -> R.string.selinux_copy_enforcing_paradox_positive
    SelinuxImpactCopyKey.AUDIT_TAMPERED -> R.string.selinux_copy_audit_tampered
    SelinuxImpactCopyKey.AUDIT_EXPOSED -> R.string.selinux_copy_audit_exposed
    SelinuxImpactCopyKey.AUDIT_RESIDUE -> R.string.selinux_copy_audit_residue
    SelinuxImpactCopyKey.AUDIT_INCONCLUSIVE -> R.string.selinux_copy_audit_inconclusive
    SelinuxImpactCopyKey.POLICY_DRIFT -> R.string.selinux_copy_policy_drift
    SelinuxImpactCopyKey.POLICY_WEAKENED -> R.string.selinux_copy_policy_weakened
    SelinuxImpactCopyKey.PERMISSIVE_LOGGED -> R.string.selinux_copy_permissive_logged
    SelinuxImpactCopyKey.PERMISSIVE_APPS_FAIL -> R.string.selinux_copy_permissive_apps_fail
    SelinuxImpactCopyKey.DISABLED_MAC -> R.string.selinux_copy_disabled_mac
    SelinuxImpactCopyKey.DISABLED_CDD -> R.string.selinux_copy_disabled_cdd
    SelinuxImpactCopyKey.UNKNOWN_INCONCLUSIVE -> R.string.selinux_copy_unknown_inconclusive
    SelinuxImpactCopyKey.SOCKET_ROOT -> R.string.selinux_copy_socket_root
    SelinuxImpactCopyKey.SOCKET_PRIVILEGED -> R.string.selinux_copy_socket_privileged
    SelinuxImpactCopyKey.SOCKET_CLEAN -> R.string.selinux_copy_socket_clean
    SelinuxImpactCopyKey.CONTEXT_KSU_PRESENT -> R.string.selinux_copy_context_ksu_present
    SelinuxImpactCopyKey.CONTEXT_CLEAN -> R.string.selinux_copy_context_clean
    SelinuxImpactCopyKey.CONTEXT_UNSTABLE -> R.string.selinux_copy_context_unstable
    SelinuxImpactCopyKey.CONTEXT_UNTRUSTED_ORACLE -> R.string.selinux_copy_context_untrusted_oracle
    SelinuxImpactCopyKey.CONTEXT_SPLIT -> R.string.selinux_copy_context_split
    SelinuxImpactCopyKey.SEQNO_SPLIT -> R.string.selinux_copy_seqno_split
    SelinuxImpactCopyKey.SEQNO_COHERENT -> R.string.selinux_copy_seqno_coherent
    SelinuxImpactCopyKey.ATTR_CURRENT_RECOGNIZED -> R.string.selinux_copy_attr_current_recognized
    SelinuxImpactCopyKey.ATTR_CURRENT_NOT_RECOGNIZED -> R.string.selinux_copy_attr_current_not_recognized
    SelinuxImpactCopyKey.ATTR_CURRENT_COVERAGE -> R.string.selinux_copy_attr_current_coverage
    SelinuxImpactCopyKey.ATTR_TIMING_ANOMALY -> R.string.selinux_copy_attr_timing_anomaly
    SelinuxImpactCopyKey.XXKSU_FD_REUSE -> R.string.selinux_copy_xxksu_fd_reuse
    SelinuxImpactCopyKey.ACCESS_TAIL -> R.string.selinux_copy_access_tail
    SelinuxImpactCopyKey.CONTEXT_NUL -> R.string.selinux_copy_context_nul
    SelinuxImpactCopyKey.APP_ZYGOTE_TIMING -> R.string.selinux_copy_app_zygote_timing
    SelinuxImpactCopyKey.AVC_EXTRA_LOOKUP -> R.string.selinux_copy_avc_extra_lookup
    SelinuxImpactCopyKey.SIDTAB_DISCREPANCY -> R.string.selinux_copy_sidtab_discrepancy
    SelinuxImpactCopyKey.CONTEXT_UNAVAILABLE -> R.string.selinux_copy_context_unavailable
    SelinuxImpactCopyKey.SEQNO_UNAVAILABLE -> R.string.selinux_copy_seqno_unavailable
    SelinuxImpactCopyKey.TRUSTED_RULE_ALLOWED -> R.string.selinux_copy_trusted_rule_allowed
    SelinuxImpactCopyKey.TIOCSTI_BOUNDARY -> R.string.selinux_copy_tiocsti_boundary
    SelinuxImpactCopyKey.ISOLATED_BOUNDARY -> R.string.selinux_copy_isolated_boundary
}
