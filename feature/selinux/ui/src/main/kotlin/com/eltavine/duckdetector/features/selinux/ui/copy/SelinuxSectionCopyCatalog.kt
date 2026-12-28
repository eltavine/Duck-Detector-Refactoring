package com.eltavine.duckdetector.features.selinux.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxSectionCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import com.eltavine.duckdetector.features.selinux.ui.R

internal val SelinuxSectionCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.from(SelinuxSectionCopyKey.entries.map(::SelinuxUiCopyKey)) { uiKey ->
        val key = uiKey.key as SelinuxSectionCopyKey
        when (key) {
            SelinuxSectionCopyKey.SECURITY_STATE -> CopyEntry.Text(R.string.selinux_copy_security_state)
            SelinuxSectionCopyKey.IMPACT -> CopyEntry.Text(R.string.selinux_copy_impact)
            SelinuxSectionCopyKey.DETECTION_METHODS -> CopyEntry.Text(R.string.selinux_copy_detection_methods)
            SelinuxSectionCopyKey.POLICY_ANALYSIS -> CopyEntry.Text(R.string.selinux_copy_policy_analysis)
            SelinuxSectionCopyKey.AUDIT_INTEGRITY -> CopyEntry.Text(R.string.selinux_copy_audit_integrity)
            SelinuxSectionCopyKey.DEVICE_INFO -> CopyEntry.Text(R.string.selinux_copy_device_info)
            SelinuxSectionCopyKey.REFERENCE -> CopyEntry.Text(R.string.selinux_copy_reference)
        }
    }
