package com.eltavine.duckdetector.features.selinux.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTimingCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import com.eltavine.duckdetector.features.selinux.ui.R

internal val SelinuxTimingCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.from(SelinuxTimingCopyKey.entries.map(::SelinuxUiCopyKey)) { uiKey ->
        val key = uiKey.key as SelinuxTimingCopyKey
        when (key) {
            SelinuxTimingCopyKey.ROW_COLLECTION_FAILED -> CopyEntry.Text(R.string.selinux_copy_row_collection_failed)
            SelinuxTimingCopyKey.ROW_NO_PARENT -> CopyEntry.Text(R.string.selinux_copy_row_no_parent)
            SelinuxTimingCopyKey.ROW_PREAMBLE -> CopyEntry.Text(R.string.selinux_copy_row_preamble)
            SelinuxTimingCopyKey.ROW_PARENT -> CopyEntry.Text(R.string.selinux_copy_row_parent)
            SelinuxTimingCopyKey.ROW_PARENT_PROTOCOL_CURRENT -> CopyEntry.Text(R.string.selinux_copy_row_parent_protocol_current)
            SelinuxTimingCopyKey.ROW_PARENT_PROTOCOL_LEGACY -> CopyEntry.Text(R.string.selinux_copy_row_parent_protocol_legacy)
            SelinuxTimingCopyKey.ROW_PARENT_MIGRATION_PARTIAL -> CopyEntry.Text(R.string.selinux_copy_row_parent_migration_partial)
            SelinuxTimingCopyKey.ROW_PARENT_PARTIAL_DIAGNOSTIC -> CopyEntry.Text(R.string.selinux_copy_row_parent_partial_diagnostic)
            SelinuxTimingCopyKey.ROW_PARENT_MISSING -> CopyEntry.Text(R.string.selinux_copy_row_parent_missing)
            SelinuxTimingCopyKey.ROW_CHILD -> CopyEntry.Text(R.string.selinux_copy_row_child)
            SelinuxTimingCopyKey.ROW_CHILD_NOTE -> CopyEntry.Text(R.string.selinux_copy_row_child_note)
            SelinuxTimingCopyKey.ROW_VALUE_NS -> CopyEntry.Text(R.string.selinux_copy_row_value_ns)
            SelinuxTimingCopyKey.ROW_VALUE_NOT_AVAILABLE -> CopyEntry.Text(R.string.selinux_copy_row_value_not_available)
        }
    }
