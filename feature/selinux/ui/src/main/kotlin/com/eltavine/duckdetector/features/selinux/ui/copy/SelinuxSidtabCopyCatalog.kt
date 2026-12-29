package com.eltavine.duckdetector.features.selinux.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxSidtabCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import com.eltavine.duckdetector.features.selinux.ui.R

internal val SelinuxSidtabCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.from(SelinuxSidtabCopyKey.entries.map(::SelinuxUiCopyKey)) { uiKey ->
        val key = uiKey.key as SelinuxSidtabCopyKey
        when (key) {
            SelinuxSidtabCopyKey.EXPLANATION_DISCREPANCY -> CopyEntry.Text(R.string.selinux_copy_sidtab_explanation_discrepancy)
            SelinuxSidtabCopyKey.EXPLANATION_NOT_OBSERVED -> CopyEntry.Text(R.string.selinux_copy_sidtab_explanation_not_observed)
            SelinuxSidtabCopyKey.EXPLANATION_INCONCLUSIVE -> CopyEntry.Text(R.string.selinux_copy_sidtab_explanation_inconclusive)
            SelinuxSidtabCopyKey.EXPLANATION_PERMISSION_LIMITED -> CopyEntry.Text(R.string.selinux_copy_sidtab_explanation_permission_limited)
            SelinuxSidtabCopyKey.EXPLANATION_UNSUPPORTED -> CopyEntry.Text(R.string.selinux_copy_sidtab_explanation_unsupported)
            SelinuxSidtabCopyKey.EXPLANATION_UNAVAILABLE -> CopyEntry.Text(R.string.selinux_copy_sidtab_explanation_unavailable)
            SelinuxSidtabCopyKey.EXPLANATION_NOT_COLLECTED -> CopyEntry.Text(R.string.selinux_copy_sidtab_explanation_not_collected)
            SelinuxSidtabCopyKey.ROW_CAPTURED -> CopyEntry.Text(R.string.selinux_copy_row_captured)
            SelinuxSidtabCopyKey.ROW_COLLECTION_POINT -> CopyEntry.Text(R.string.selinux_copy_row_collection_point)
            SelinuxSidtabCopyKey.ROW_ATTEMPTED_UPTIME -> CopyEntry.Text(R.string.selinux_copy_row_attempted_uptime)
            SelinuxSidtabCopyKey.ROW_ATTEMPTED -> CopyEntry.Text(R.string.selinux_copy_row_attempted)
            SelinuxSidtabCopyKey.ROW_NOT_ATTEMPTED -> CopyEntry.Text(R.string.selinux_copy_row_not_attempted)
            SelinuxSidtabCopyKey.ROW_DETAILS -> CopyEntry.Text(R.string.selinux_copy_row_details)
            SelinuxSidtabCopyKey.ROW_ROUND -> CopyEntry.Text(R.string.selinux_copy_row_round)
            SelinuxSidtabCopyKey.ROW_CONTROLS -> CopyEntry.Text(R.string.selinux_copy_row_controls)
            SelinuxSidtabCopyKey.ROW_TRANSACTION -> CopyEntry.Text(R.string.selinux_copy_row_transaction)
        }
    }
