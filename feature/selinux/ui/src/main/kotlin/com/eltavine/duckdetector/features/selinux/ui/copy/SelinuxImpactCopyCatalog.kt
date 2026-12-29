package com.eltavine.duckdetector.features.selinux.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxImpactCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import com.eltavine.duckdetector.features.selinux.ui.R

internal val SelinuxImpactCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.from(SelinuxImpactCopyKey.entries.map(::SelinuxUiCopyKey)) { uiKey ->
        val key = uiKey.key as SelinuxImpactCopyKey
        when (key) {
            SelinuxImpactCopyKey.LOADING_GATHERING -> CopyEntry.Text(R.string.selinux_copy_loading_gathering)
            SelinuxImpactCopyKey.FAILED_FALLBACK -> CopyEntry.Text(R.string.selinux_copy_failed_fallback)
            SelinuxImpactCopyKey.ENFORCING_MAC_ACTIVE -> CopyEntry.Text(R.string.selinux_copy_enforcing_mac_active)
            SelinuxImpactCopyKey.ENFORCING_VIOLATIONS_BLOCKED -> CopyEntry.Text(R.string.selinux_copy_enforcing_violations_blocked)
            SelinuxImpactCopyKey.ENFORCING_PARADOX_POSITIVE -> CopyEntry.Text(R.string.selinux_copy_enforcing_paradox_positive)
            SelinuxImpactCopyKey.AUDIT_TAMPERED -> CopyEntry.Text(R.string.selinux_copy_audit_tampered)
            SelinuxImpactCopyKey.AUDIT_EXPOSED -> CopyEntry.Text(R.string.selinux_copy_audit_exposed)
            SelinuxImpactCopyKey.AUDIT_RESIDUE -> CopyEntry.Text(R.string.selinux_copy_audit_residue)
            SelinuxImpactCopyKey.AUDIT_INCONCLUSIVE -> CopyEntry.Text(R.string.selinux_copy_audit_inconclusive)
            SelinuxImpactCopyKey.POLICY_DRIFT -> CopyEntry.Text(R.string.selinux_copy_policy_drift)
            SelinuxImpactCopyKey.POLICY_WEAKENED -> CopyEntry.Text(R.string.selinux_copy_policy_weakened)
            SelinuxImpactCopyKey.PERMISSIVE_LOGGED -> CopyEntry.Text(R.string.selinux_copy_permissive_logged)
            SelinuxImpactCopyKey.PERMISSIVE_APPS_FAIL -> CopyEntry.Text(R.string.selinux_copy_permissive_apps_fail)
            SelinuxImpactCopyKey.DISABLED_MAC -> CopyEntry.Text(R.string.selinux_copy_disabled_mac)
            SelinuxImpactCopyKey.DISABLED_CDD -> CopyEntry.Text(R.string.selinux_copy_disabled_cdd)
            SelinuxImpactCopyKey.UNKNOWN_INCONCLUSIVE -> CopyEntry.Text(R.string.selinux_copy_unknown_inconclusive)
            SelinuxImpactCopyKey.SOCKET_ROOT -> CopyEntry.Text(R.string.selinux_copy_socket_root)
            SelinuxImpactCopyKey.SOCKET_PRIVILEGED -> CopyEntry.Text(R.string.selinux_copy_socket_privileged)
            SelinuxImpactCopyKey.SOCKET_CLEAN -> CopyEntry.Text(R.string.selinux_copy_socket_clean)
            SelinuxImpactCopyKey.CONTEXT_KSU_PRESENT -> CopyEntry.Text(R.string.selinux_copy_context_ksu_present)
            SelinuxImpactCopyKey.CONTEXT_CLEAN -> CopyEntry.Text(R.string.selinux_copy_context_clean)
            SelinuxImpactCopyKey.CONTEXT_UNSTABLE -> CopyEntry.Text(R.string.selinux_copy_context_unstable)
            SelinuxImpactCopyKey.CONTEXT_UNTRUSTED_ORACLE -> CopyEntry.Text(R.string.selinux_copy_context_untrusted_oracle)
            SelinuxImpactCopyKey.CONTEXT_SPLIT -> CopyEntry.Text(R.string.selinux_copy_context_split)
            SelinuxImpactCopyKey.SEQNO_SPLIT -> CopyEntry.Text(R.string.selinux_copy_seqno_split)
            SelinuxImpactCopyKey.SEQNO_COHERENT -> CopyEntry.Text(R.string.selinux_copy_seqno_coherent)
            SelinuxImpactCopyKey.ATTR_CURRENT_RECOGNIZED -> CopyEntry.Text(R.string.selinux_copy_attr_current_recognized)
            SelinuxImpactCopyKey.ATTR_CURRENT_NOT_RECOGNIZED -> CopyEntry.Text(R.string.selinux_copy_attr_current_not_recognized)
            SelinuxImpactCopyKey.ATTR_CURRENT_COVERAGE -> CopyEntry.Text(R.string.selinux_copy_attr_current_coverage)
            SelinuxImpactCopyKey.ATTR_TIMING_ANOMALY -> CopyEntry.Text(R.string.selinux_copy_attr_timing_anomaly)
            SelinuxImpactCopyKey.XXKSU_FD_REUSE -> CopyEntry.Text(R.string.selinux_copy_xxksu_fd_reuse)
            SelinuxImpactCopyKey.ACCESS_TAIL -> CopyEntry.Text(R.string.selinux_copy_access_tail)
            SelinuxImpactCopyKey.CONTEXT_NUL -> CopyEntry.Text(R.string.selinux_copy_context_nul)
            SelinuxImpactCopyKey.APP_ZYGOTE_TIMING -> CopyEntry.Text(R.string.selinux_copy_app_zygote_timing)
            SelinuxImpactCopyKey.AVC_EXTRA_LOOKUP -> CopyEntry.Text(R.string.selinux_copy_avc_extra_lookup)
            SelinuxImpactCopyKey.SIDTAB_DISCREPANCY -> CopyEntry.Text(R.string.selinux_copy_sidtab_discrepancy)
            SelinuxImpactCopyKey.CONTEXT_UNAVAILABLE -> CopyEntry.Text(R.string.selinux_copy_context_unavailable)
            SelinuxImpactCopyKey.SEQNO_UNAVAILABLE -> CopyEntry.Text(R.string.selinux_copy_seqno_unavailable)
            SelinuxImpactCopyKey.TRUSTED_RULE_ALLOWED -> CopyEntry.Text(R.string.selinux_copy_trusted_rule_allowed)
            SelinuxImpactCopyKey.TIOCSTI_BOUNDARY -> CopyEntry.Text(R.string.selinux_copy_tiocsti_boundary)
            SelinuxImpactCopyKey.ISOLATED_BOUNDARY -> CopyEntry.Text(R.string.selinux_copy_isolated_boundary)
        }
    }
