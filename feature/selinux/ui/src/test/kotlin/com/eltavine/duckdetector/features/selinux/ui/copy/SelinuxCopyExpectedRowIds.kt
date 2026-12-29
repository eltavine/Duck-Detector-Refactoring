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

import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxSectionCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxSidtabCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTimingCopyKey
import com.eltavine.duckdetector.features.selinux.ui.R

internal fun expectedRowsId(key: SelinuxRowsCopyKey): Int = when (key) {
    SelinuxRowsCopyKey.STATE_MODE -> R.string.selinux_copy_state_mode
    SelinuxRowsCopyKey.STATE_POLICY_ENFORCED -> R.string.selinux_copy_state_policy_enforced
    SelinuxRowsCopyKey.STATE_MAC_ACTIVE -> R.string.selinux_copy_state_mac_active
    SelinuxRowsCopyKey.STATE_FILESYSTEM -> R.string.selinux_copy_state_filesystem
    SelinuxRowsCopyKey.STATE_DETECTION_PATH -> R.string.selinux_copy_state_detection_path
    SelinuxRowsCopyKey.STATE_PROCESS_CONTEXT -> R.string.selinux_copy_state_process_context
    SelinuxRowsCopyKey.STATE_CLASSES_UNREADABLE_DETAIL -> R.string.selinux_copy_state_classes_unreadable_detail
    SelinuxRowsCopyKey.POLICY_STRENGTH -> R.string.selinux_copy_policy_strength
    SelinuxRowsCopyKey.POLICY_VERSION -> R.string.selinux_copy_policy_version
    SelinuxRowsCopyKey.POLICY_SECURITY_CLASSES -> R.string.selinux_copy_policy_security_classes
    SelinuxRowsCopyKey.POLICY_PROCESS_CONTEXT -> R.string.selinux_copy_policy_process_context
    SelinuxRowsCopyKey.POLICY_DANGEROUS_TYPES -> R.string.selinux_copy_policy_dangerous_types
    SelinuxRowsCopyKey.POLICY_PERMISSIVE_DOMAINS -> R.string.selinux_copy_policy_permissive_domains
    SelinuxRowsCopyKey.POLICY_MISSING_CLASSES_DETAIL -> R.string.selinux_copy_policy_missing_classes_detail
    SelinuxRowsCopyKey.AGGREGATE_ALLOWED_COUNT -> R.string.selinux_copy_aggregate_allowed_count
    SelinuxRowsCopyKey.AGGREGATE_DENIED_COUNT -> R.string.selinux_copy_aggregate_denied_count
    SelinuxRowsCopyKey.AGGREGATE_UNAVAILABLE_COUNT -> R.string.selinux_copy_aggregate_unavailable_count
    SelinuxRowsCopyKey.AGGREGATE_ALLOWED_DETAIL -> R.string.selinux_copy_aggregate_allowed_detail
    SelinuxRowsCopyKey.AGGREGATE_DENIED_DETAIL -> R.string.selinux_copy_aggregate_denied_detail
    SelinuxRowsCopyKey.AGGREGATE_UNAVAILABLE_DETAIL -> R.string.selinux_copy_aggregate_unavailable_detail
    SelinuxRowsCopyKey.AUDIT_SURFACE -> R.string.selinux_copy_audit_surface
    SelinuxRowsCopyKey.AUDIT_RUNTIME_MARKERS -> R.string.selinux_copy_audit_runtime_markers
    SelinuxRowsCopyKey.AUDIT_AVC_SIDE_CHANNEL -> R.string.selinux_copy_audit_avc_side_channel
    SelinuxRowsCopyKey.AUDIT_SU_RELATED_AVC -> R.string.selinux_copy_audit_su_related_avc
    SelinuxRowsCopyKey.AUDIT_RESIDUE_PATHS -> R.string.selinux_copy_audit_residue_paths
    SelinuxRowsCopyKey.AUDIT_HIT_COUNT -> R.plurals.selinux_copy_audit_hit_count
    SelinuxRowsCopyKey.AUDIT_RUNTIME_HITS_DETAIL -> R.string.selinux_copy_audit_runtime_hits_detail
    SelinuxRowsCopyKey.AUDIT_RUNTIME_CLEAN_DETAIL -> R.string.selinux_copy_audit_runtime_clean_detail
    SelinuxRowsCopyKey.AUDIT_LOGS_UNREADABLE_DETAIL -> R.string.selinux_copy_audit_logs_unreadable_detail
    SelinuxRowsCopyKey.AUDIT_SIDE_CHANNEL_HITS_DETAIL -> R.string.selinux_copy_audit_side_channel_hits_detail
    SelinuxRowsCopyKey.AUDIT_SIDE_CHANNEL_DIRECT_CLEAN_DETAIL -> R.string.selinux_copy_audit_side_channel_direct_clean_detail
    SelinuxRowsCopyKey.AUDIT_SIDE_CHANNEL_CLEAN_DETAIL -> R.string.selinux_copy_audit_side_channel_clean_detail
    SelinuxRowsCopyKey.AUDIT_SU_ACTOR_HITS_DETAIL -> R.string.selinux_copy_audit_su_actor_hits_detail
    SelinuxRowsCopyKey.AUDIT_SU_ACTOR_CLEAN_DETAIL -> R.string.selinux_copy_audit_su_actor_clean_detail
    SelinuxRowsCopyKey.AUDIT_RESIDUE_HITS_DETAIL -> R.string.selinux_copy_audit_residue_hits_detail
    SelinuxRowsCopyKey.AUDIT_RESIDUE_NONE_DETAIL -> R.string.selinux_copy_audit_residue_none_detail
    SelinuxRowsCopyKey.AUDIT_RESIDUE_HIDDEN_DETAIL -> R.string.selinux_copy_audit_residue_hidden_detail
    SelinuxRowsCopyKey.DEVICE_ANDROID -> R.string.selinux_copy_device_android
    SelinuxRowsCopyKey.DEVICE_API_LEVEL -> R.string.selinux_copy_device_api_level
    SelinuxRowsCopyKey.DEVICE_REQUIRED_SINCE -> R.string.selinux_copy_device_required_since
    SelinuxRowsCopyKey.DEVICE_REQUIRED_SINCE_VALUE -> R.string.selinux_copy_device_required_since_value
    SelinuxRowsCopyKey.REFERENCE_PARADOX -> R.string.selinux_copy_reference_paradox
    SelinuxRowsCopyKey.REFERENCE_ENFORCING -> R.string.selinux_copy_reference_enforcing
    SelinuxRowsCopyKey.REFERENCE_PRODUCTION -> R.string.selinux_copy_reference_production
    SelinuxRowsCopyKey.REFERENCE_APP_ZYGOTE_CONTEXT -> R.string.selinux_copy_reference_app_zygote_context
    SelinuxRowsCopyKey.REFERENCE_APP_ZYGOTE_CARRIER -> R.string.selinux_copy_reference_app_zygote_carrier
    SelinuxRowsCopyKey.REFERENCE_SEQNO -> R.string.selinux_copy_reference_seqno
    SelinuxRowsCopyKey.REFERENCE_AUDIT_REWRITE -> R.string.selinux_copy_reference_audit_rewrite
    SelinuxRowsCopyKey.REFERENCE_AVC_LEAK -> R.string.selinux_copy_reference_avc_leak
    SelinuxRowsCopyKey.REFERENCE_AVC_FIELDS -> R.string.selinux_copy_reference_avc_fields
    SelinuxRowsCopyKey.AUDIT_RESIDUE_READABLE -> R.string.selinux_copy_audit_residue_readable
    SelinuxRowsCopyKey.POLICY_NOTE_VERSION_MEETS_MINIMUM -> R.string.selinux_copy_policy_note_version_meets_minimum
    SelinuxRowsCopyKey.POLICY_NOTE_VERSION_BELOW_MINIMUM -> R.string.selinux_copy_policy_note_version_below_minimum
    SelinuxRowsCopyKey.POLICY_NOTE_VERSION_UNREADABLE -> R.string.selinux_copy_policy_note_version_unreadable
    SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_COMPLETE -> R.string.selinux_copy_policy_note_classes_complete
    SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_MISSING -> R.string.selinux_copy_policy_note_classes_missing
    SelinuxRowsCopyKey.POLICY_NOTE_CLASSES_UNREADABLE -> R.string.selinux_copy_policy_note_classes_unreadable
    SelinuxRowsCopyKey.POLICY_NOTE_DANGEROUS_CONTEXT_TYPES -> R.string.selinux_copy_policy_note_dangerous_context_types
    SelinuxRowsCopyKey.POLICY_NOTE_CONTEXT_TYPE_NORMAL -> R.string.selinux_copy_policy_note_context_type_normal
    SelinuxRowsCopyKey.POLICY_NOTE_PERMISSIVE_DOMAINS_FOUND -> R.string.selinux_copy_policy_note_permissive_domains_found
    SelinuxRowsCopyKey.POLICY_NOTE_NO_PERMISSIVE_DOMAINS -> R.string.selinux_copy_policy_note_no_permissive_domains
    SelinuxRowsCopyKey.AUDIT_NOTE_PROBES_EXPOSED_TAMPERING -> R.string.selinux_copy_audit_note_probes_exposed_tampering
    SelinuxRowsCopyKey.AUDIT_NOTE_SIDE_CHANNEL_LEAK_DIRECT -> R.string.selinux_copy_audit_note_side_channel_leak_direct
    SelinuxRowsCopyKey.AUDIT_NOTE_SIDE_CHANNEL_LEAK_LOGS -> R.string.selinux_copy_audit_note_side_channel_leak_logs
    SelinuxRowsCopyKey.AUDIT_NOTE_DIRECT_PROBE_NOT_LEAKED -> R.string.selinux_copy_audit_note_direct_probe_not_leaked
    SelinuxRowsCopyKey.AUDIT_NOTE_EVENT_BUFFER_CLEAN -> R.string.selinux_copy_audit_note_event_buffer_clean
    SelinuxRowsCopyKey.AUDIT_NOTE_EVENTS_NOT_GUARANTEED -> R.string.selinux_copy_audit_note_events_not_guaranteed
    SelinuxRowsCopyKey.AUDIT_NOTE_EVENT_LOGS_UNAVAILABLE -> R.string.selinux_copy_audit_note_event_logs_unavailable
    SelinuxRowsCopyKey.AUDIT_NOTE_SU_ACTOR_REFERENCED -> R.string.selinux_copy_audit_note_su_actor_referenced
    SelinuxRowsCopyKey.AUDIT_NOTE_RESIDUE_FOUND -> R.string.selinux_copy_audit_note_residue_found
    SelinuxRowsCopyKey.AUDIT_NOTE_NO_RESIDUE -> R.string.selinux_copy_audit_note_no_residue
    SelinuxRowsCopyKey.AUDIT_NOTE_RESIDUE_UNCHECKED -> R.string.selinux_copy_audit_note_residue_unchecked
    SelinuxRowsCopyKey.AUDIT_NOTE_ABSENCE_NOT_PROOF -> R.string.selinux_copy_audit_note_absence_not_proof
    SelinuxRowsCopyKey.AUDIT_EVIDENCE_UNEXPECTED_ALLOW -> R.string.selinux_copy_audit_evidence_unexpected_allow
    SelinuxRowsCopyKey.AUDIT_EVIDENCE_UNEXPECTED_ALLOW_DETAIL -> R.string.selinux_copy_audit_evidence_unexpected_allow_detail
    SelinuxRowsCopyKey.AUDIT_EVIDENCE_LOG_TAG -> R.string.selinux_copy_audit_evidence_log_tag
    SelinuxRowsCopyKey.AUDIT_EVIDENCE_NATIVE_HOOK -> R.string.selinux_copy_audit_evidence_native_hook
    SelinuxRowsCopyKey.AUDIT_EVIDENCE_FAKE_TCONTEXT -> R.string.selinux_copy_audit_evidence_fake_tcontext
    SelinuxRowsCopyKey.AUDIT_EVIDENCE_TCONTEXT_MISMATCH -> R.string.selinux_copy_audit_evidence_tcontext_mismatch
    SelinuxRowsCopyKey.AUDIT_EVIDENCE_EXPECTED_TCONTEXT -> R.string.selinux_copy_audit_evidence_expected_tcontext
    SelinuxRowsCopyKey.AUDIT_EVIDENCE_PRIV_APP_ALIAS -> R.string.selinux_copy_audit_evidence_priv_app_alias
    SelinuxRowsCopyKey.AUDIT_EVIDENCE_AVC_DENIAL_LEAK -> R.string.selinux_copy_audit_evidence_avc_denial_leak
    SelinuxRowsCopyKey.AUDIT_EVIDENCE_SU_RELATED_AVC -> R.string.selinux_copy_audit_evidence_su_related_avc
    SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_DIRECTORY -> R.string.selinux_copy_audit_residue_label_module_directory
    SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_PENDING_MODULE_UPDATE -> R.string.selinux_copy_audit_residue_label_pending_module_update
    SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_MODULE_METADATA -> R.string.selinux_copy_audit_residue_label_module_metadata
    SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_ZN_TARGET_LIST -> R.string.selinux_copy_audit_residue_label_zn_target_list
    SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_SERVICE_SCRIPT -> R.string.selinux_copy_audit_residue_label_service_script
    SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_SEPOLICY_PATCH -> R.string.selinux_copy_audit_residue_label_sepolicy_patch
    SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_ARM64_NATIVE_HOOK -> R.string.selinux_copy_audit_residue_label_arm64_native_hook
    SelinuxRowsCopyKey.AUDIT_RESIDUE_LABEL_X64_NATIVE_HOOK -> R.string.selinux_copy_audit_residue_label_x64_native_hook
    SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_MODULE_DIRECTORY -> R.string.selinux_copy_audit_residue_detail_module_directory
    SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_PENDING_MODULE_UPDATE -> R.string.selinux_copy_audit_residue_detail_pending_module_update
    SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_MODULE_METADATA -> R.string.selinux_copy_audit_residue_detail_module_metadata
    SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_ZN_TARGET_LIST -> R.string.selinux_copy_audit_residue_detail_zn_target_list
    SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_SERVICE_SCRIPT -> R.string.selinux_copy_audit_residue_detail_service_script
    SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_SEPOLICY_PATCH -> R.string.selinux_copy_audit_residue_detail_sepolicy_patch
    SelinuxRowsCopyKey.AUDIT_RESIDUE_DETAIL_NATIVE_HOOK -> R.string.selinux_copy_audit_residue_detail_native_hook
    SelinuxRowsCopyKey.AUDIT_RESIDUE_PATH_DETAIL_TEMPLATE -> R.string.selinux_copy_audit_residue_path_detail_template
    SelinuxRowsCopyKey.AUDIT_LOGCAT_TIMEOUT -> R.string.selinux_copy_audit_logcat_timeout
    SelinuxRowsCopyKey.AUDIT_LOGCAT_NOT_READABLE -> R.string.selinux_copy_audit_logcat_not_readable
    SelinuxRowsCopyKey.AUDIT_LOGCAT_FAILED -> R.string.selinux_copy_audit_logcat_failed
    SelinuxRowsCopyKey.AUDIT_FAILURE_DIRECT_PROBE_STILL_WORKED -> R.string.selinux_copy_audit_failure_direct_probe_still_worked
}

internal fun expectedSectionId(key: SelinuxSectionCopyKey): Int = when (key) {
    SelinuxSectionCopyKey.SECURITY_STATE -> R.string.selinux_copy_security_state
    SelinuxSectionCopyKey.IMPACT -> R.string.selinux_copy_impact
    SelinuxSectionCopyKey.DETECTION_METHODS -> R.string.selinux_copy_detection_methods
    SelinuxSectionCopyKey.POLICY_ANALYSIS -> R.string.selinux_copy_policy_analysis
    SelinuxSectionCopyKey.AUDIT_INTEGRITY -> R.string.selinux_copy_audit_integrity
    SelinuxSectionCopyKey.DEVICE_INFO -> R.string.selinux_copy_device_info
    SelinuxSectionCopyKey.REFERENCE -> R.string.selinux_copy_reference
}

internal fun expectedSidtabId(key: SelinuxSidtabCopyKey): Int = when (key) {
    SelinuxSidtabCopyKey.EXPLANATION_DISCREPANCY -> R.string.selinux_copy_sidtab_explanation_discrepancy
    SelinuxSidtabCopyKey.EXPLANATION_NOT_OBSERVED -> R.string.selinux_copy_sidtab_explanation_not_observed
    SelinuxSidtabCopyKey.EXPLANATION_INCONCLUSIVE -> R.string.selinux_copy_sidtab_explanation_inconclusive
    SelinuxSidtabCopyKey.EXPLANATION_PERMISSION_LIMITED -> R.string.selinux_copy_sidtab_explanation_permission_limited
    SelinuxSidtabCopyKey.EXPLANATION_UNSUPPORTED -> R.string.selinux_copy_sidtab_explanation_unsupported
    SelinuxSidtabCopyKey.EXPLANATION_UNAVAILABLE -> R.string.selinux_copy_sidtab_explanation_unavailable
    SelinuxSidtabCopyKey.EXPLANATION_NOT_COLLECTED -> R.string.selinux_copy_sidtab_explanation_not_collected
    SelinuxSidtabCopyKey.ROW_CAPTURED -> R.string.selinux_copy_row_captured
    SelinuxSidtabCopyKey.ROW_COLLECTION_POINT -> R.string.selinux_copy_row_collection_point
    SelinuxSidtabCopyKey.ROW_ATTEMPTED_UPTIME -> R.string.selinux_copy_row_attempted_uptime
    SelinuxSidtabCopyKey.ROW_ATTEMPTED -> R.string.selinux_copy_row_attempted
    SelinuxSidtabCopyKey.ROW_NOT_ATTEMPTED -> R.string.selinux_copy_row_not_attempted
    SelinuxSidtabCopyKey.ROW_DETAILS -> R.string.selinux_copy_row_details
    SelinuxSidtabCopyKey.ROW_ROUND -> R.string.selinux_copy_row_round
    SelinuxSidtabCopyKey.ROW_CONTROLS -> R.string.selinux_copy_row_controls
    SelinuxSidtabCopyKey.ROW_TRANSACTION -> R.string.selinux_copy_row_transaction
}

internal fun expectedTimingId(key: SelinuxTimingCopyKey): Int = when (key) {
    SelinuxTimingCopyKey.ROW_COLLECTION_FAILED -> R.string.selinux_copy_row_collection_failed
    SelinuxTimingCopyKey.ROW_NO_PARENT -> R.string.selinux_copy_row_no_parent
    SelinuxTimingCopyKey.ROW_PREAMBLE -> R.string.selinux_copy_row_preamble
    SelinuxTimingCopyKey.ROW_PARENT -> R.string.selinux_copy_row_parent
    SelinuxTimingCopyKey.ROW_PARENT_PROTOCOL_CURRENT -> R.string.selinux_copy_row_parent_protocol_current
    SelinuxTimingCopyKey.ROW_PARENT_PROTOCOL_LEGACY -> R.string.selinux_copy_row_parent_protocol_legacy
    SelinuxTimingCopyKey.ROW_PARENT_MIGRATION_PARTIAL -> R.string.selinux_copy_row_parent_migration_partial
    SelinuxTimingCopyKey.ROW_PARENT_PARTIAL_DIAGNOSTIC -> R.string.selinux_copy_row_parent_partial_diagnostic
    SelinuxTimingCopyKey.ROW_PARENT_MISSING -> R.string.selinux_copy_row_parent_missing
    SelinuxTimingCopyKey.ROW_CHILD -> R.string.selinux_copy_row_child
    SelinuxTimingCopyKey.ROW_CHILD_NOTE -> R.string.selinux_copy_row_child_note
    SelinuxTimingCopyKey.ROW_VALUE_NS -> R.string.selinux_copy_row_value_ns
    SelinuxTimingCopyKey.ROW_VALUE_NOT_AVAILABLE -> R.string.selinux_copy_row_value_not_available
}
