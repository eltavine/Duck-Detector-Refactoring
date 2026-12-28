package com.eltavine.duckdetector.features.selinux.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import com.eltavine.duckdetector.features.selinux.ui.R

internal val SelinuxRowsCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.from(SelinuxRowsCopyKey.entries.map(::SelinuxUiCopyKey)) { uiKey ->
        val key = uiKey.key as SelinuxRowsCopyKey
        when (key) {
            SelinuxRowsCopyKey.STATE_MODE -> CopyEntry.Text(R.string.selinux_copy_state_mode)
            SelinuxRowsCopyKey.STATE_POLICY_ENFORCED -> CopyEntry.Text(R.string.selinux_copy_state_policy_enforced)
            SelinuxRowsCopyKey.STATE_MAC_ACTIVE -> CopyEntry.Text(R.string.selinux_copy_state_mac_active)
            SelinuxRowsCopyKey.STATE_FILESYSTEM -> CopyEntry.Text(R.string.selinux_copy_state_filesystem)
            SelinuxRowsCopyKey.STATE_DETECTION_PATH -> CopyEntry.Text(R.string.selinux_copy_state_detection_path)
            SelinuxRowsCopyKey.STATE_PROCESS_CONTEXT -> CopyEntry.Text(R.string.selinux_copy_state_process_context)
            SelinuxRowsCopyKey.STATE_CLASSES_UNREADABLE_DETAIL -> CopyEntry.Text(R.string.selinux_copy_state_classes_unreadable_detail)
            SelinuxRowsCopyKey.POLICY_STRENGTH -> CopyEntry.Text(R.string.selinux_copy_policy_strength)
            SelinuxRowsCopyKey.POLICY_VERSION -> CopyEntry.Text(R.string.selinux_copy_policy_version)
            SelinuxRowsCopyKey.POLICY_SECURITY_CLASSES -> CopyEntry.Text(R.string.selinux_copy_policy_security_classes)
            SelinuxRowsCopyKey.POLICY_PROCESS_CONTEXT -> CopyEntry.Text(R.string.selinux_copy_policy_process_context)
            SelinuxRowsCopyKey.POLICY_DANGEROUS_TYPES -> CopyEntry.Text(R.string.selinux_copy_policy_dangerous_types)
            SelinuxRowsCopyKey.POLICY_PERMISSIVE_DOMAINS -> CopyEntry.Text(R.string.selinux_copy_policy_permissive_domains)
            SelinuxRowsCopyKey.POLICY_MISSING_CLASSES_DETAIL -> CopyEntry.Text(R.string.selinux_copy_policy_missing_classes_detail)
            SelinuxRowsCopyKey.AGGREGATE_ALLOWED_COUNT -> CopyEntry.Text(R.string.selinux_copy_aggregate_allowed_count)
            SelinuxRowsCopyKey.AGGREGATE_DENIED_COUNT -> CopyEntry.Text(R.string.selinux_copy_aggregate_denied_count)
            SelinuxRowsCopyKey.AGGREGATE_UNAVAILABLE_COUNT -> CopyEntry.Text(R.string.selinux_copy_aggregate_unavailable_count)
            SelinuxRowsCopyKey.AGGREGATE_ALLOWED_DETAIL -> CopyEntry.Text(R.string.selinux_copy_aggregate_allowed_detail)
            SelinuxRowsCopyKey.AGGREGATE_DENIED_DETAIL -> CopyEntry.Text(R.string.selinux_copy_aggregate_denied_detail)
            SelinuxRowsCopyKey.AGGREGATE_UNAVAILABLE_DETAIL -> CopyEntry.Text(R.string.selinux_copy_aggregate_unavailable_detail)
            SelinuxRowsCopyKey.AUDIT_SURFACE -> CopyEntry.Text(R.string.selinux_copy_audit_surface)
            SelinuxRowsCopyKey.AUDIT_RUNTIME_MARKERS -> CopyEntry.Text(R.string.selinux_copy_audit_runtime_markers)
            SelinuxRowsCopyKey.AUDIT_AVC_SIDE_CHANNEL -> CopyEntry.Text(R.string.selinux_copy_audit_avc_side_channel)
            SelinuxRowsCopyKey.AUDIT_SU_RELATED_AVC -> CopyEntry.Text(R.string.selinux_copy_audit_su_related_avc)
            SelinuxRowsCopyKey.AUDIT_RESIDUE_PATHS -> CopyEntry.Text(R.string.selinux_copy_audit_residue_paths)
            SelinuxRowsCopyKey.AUDIT_HIT_COUNT -> CopyEntry.Plural(R.plurals.selinux_copy_audit_hit_count)
            SelinuxRowsCopyKey.AUDIT_RUNTIME_HITS_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_runtime_hits_detail)
            SelinuxRowsCopyKey.AUDIT_RUNTIME_CLEAN_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_runtime_clean_detail)
            SelinuxRowsCopyKey.AUDIT_LOGS_UNREADABLE_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_logs_unreadable_detail)
            SelinuxRowsCopyKey.AUDIT_SIDE_CHANNEL_HITS_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_side_channel_hits_detail)
            SelinuxRowsCopyKey.AUDIT_SIDE_CHANNEL_DIRECT_CLEAN_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_side_channel_direct_clean_detail)
            SelinuxRowsCopyKey.AUDIT_SIDE_CHANNEL_CLEAN_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_side_channel_clean_detail)
            SelinuxRowsCopyKey.AUDIT_SU_ACTOR_HITS_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_su_actor_hits_detail)
            SelinuxRowsCopyKey.AUDIT_SU_ACTOR_CLEAN_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_su_actor_clean_detail)
            SelinuxRowsCopyKey.AUDIT_RESIDUE_HITS_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_residue_hits_detail)
            SelinuxRowsCopyKey.AUDIT_RESIDUE_NONE_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_residue_none_detail)
            SelinuxRowsCopyKey.AUDIT_RESIDUE_HIDDEN_DETAIL -> CopyEntry.Text(R.string.selinux_copy_audit_residue_hidden_detail)
            SelinuxRowsCopyKey.DEVICE_ANDROID -> CopyEntry.Text(R.string.selinux_copy_device_android)
            SelinuxRowsCopyKey.DEVICE_API_LEVEL -> CopyEntry.Text(R.string.selinux_copy_device_api_level)
            SelinuxRowsCopyKey.DEVICE_REQUIRED_SINCE -> CopyEntry.Text(R.string.selinux_copy_device_required_since)
            SelinuxRowsCopyKey.DEVICE_REQUIRED_SINCE_VALUE -> CopyEntry.Text(R.string.selinux_copy_device_required_since_value)
            SelinuxRowsCopyKey.REFERENCE_PARADOX -> CopyEntry.Text(R.string.selinux_copy_reference_paradox)
            SelinuxRowsCopyKey.REFERENCE_ENFORCING -> CopyEntry.Text(R.string.selinux_copy_reference_enforcing)
            SelinuxRowsCopyKey.REFERENCE_PRODUCTION -> CopyEntry.Text(R.string.selinux_copy_reference_production)
            SelinuxRowsCopyKey.REFERENCE_APP_ZYGOTE_CONTEXT -> CopyEntry.Text(R.string.selinux_copy_reference_app_zygote_context)
            SelinuxRowsCopyKey.REFERENCE_APP_ZYGOTE_CARRIER -> CopyEntry.Text(R.string.selinux_copy_reference_app_zygote_carrier)
            SelinuxRowsCopyKey.REFERENCE_SEQNO -> CopyEntry.Text(R.string.selinux_copy_reference_seqno)
            SelinuxRowsCopyKey.REFERENCE_AUDIT_REWRITE -> CopyEntry.Text(R.string.selinux_copy_reference_audit_rewrite)
            SelinuxRowsCopyKey.REFERENCE_AVC_LEAK -> CopyEntry.Text(R.string.selinux_copy_reference_avc_leak)
            SelinuxRowsCopyKey.REFERENCE_AVC_FIELDS -> CopyEntry.Text(R.string.selinux_copy_reference_avc_fields)
            SelinuxRowsCopyKey.AUDIT_RESIDUE_READABLE -> CopyEntry.Text(R.string.selinux_copy_audit_residue_readable)
        }
    }
