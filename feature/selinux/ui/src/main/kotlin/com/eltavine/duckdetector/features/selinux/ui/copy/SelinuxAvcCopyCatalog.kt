package com.eltavine.duckdetector.features.selinux.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxAvcCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import com.eltavine.duckdetector.features.selinux.ui.R

internal val SelinuxAvcCopyCatalog: AndroidCopyCatalog =
    AndroidCopyCatalog.from(SelinuxAvcCopyKey.entries.map(::SelinuxUiCopyKey)) { uiKey ->
        val key = uiKey.key as SelinuxAvcCopyKey
        when (key) {
            SelinuxAvcCopyKey.EXPLANATION_ONE_TWO -> CopyEntry.Text(R.string.selinux_copy_explanation_one_two)
            SelinuxAvcCopyKey.EXPLANATION_TWO_TWO -> CopyEntry.Text(R.string.selinux_copy_explanation_two_two)
            SelinuxAvcCopyKey.EXPLANATION_ONE_ONE -> CopyEntry.Text(R.string.selinux_copy_explanation_one_one)
            SelinuxAvcCopyKey.EXPLANATION_UNCLASSIFIED -> CopyEntry.Text(R.string.selinux_copy_explanation_unclassified)
            SelinuxAvcCopyKey.EXPLANATION_TIMING_ONLY -> CopyEntry.Text(R.string.selinux_copy_explanation_timing_only)
            SelinuxAvcCopyKey.EXPLANATION_PERMISSION_LIMITED -> CopyEntry.Text(R.string.selinux_copy_explanation_permission_limited)
            SelinuxAvcCopyKey.EXPLANATION_UNSUPPORTED -> CopyEntry.Text(R.string.selinux_copy_explanation_unsupported)
            SelinuxAvcCopyKey.EXPLANATION_INCONCLUSIVE -> CopyEntry.Text(R.string.selinux_copy_explanation_inconclusive)
            SelinuxAvcCopyKey.EXPLANATION_UNAVAILABLE -> CopyEntry.Text(R.string.selinux_copy_explanation_unavailable)
            SelinuxAvcCopyKey.EXPLANATION_NOT_COLLECTED -> CopyEntry.Text(R.string.selinux_copy_explanation_not_collected)
            SelinuxAvcCopyKey.ROW_COLLECTION_FAILED -> CopyEntry.Text(R.string.selinux_copy_avc_collection_failed)
            SelinuxAvcCopyKey.ROW_RETAINED -> CopyEntry.Text(R.string.selinux_copy_row_retained)
            SelinuxAvcCopyKey.ROW_STEP -> CopyEntry.Text(R.string.selinux_copy_row_step)
            SelinuxAvcCopyKey.ROW_UNEXPECTED_WRITE -> CopyEntry.Text(R.string.selinux_copy_row_unexpected_write)
            SelinuxAvcCopyKey.ROW_IDENTITY_CHANGED -> CopyEntry.Text(R.string.selinux_copy_row_identity_changed)
            SelinuxAvcCopyKey.ROW_CPU -> CopyEntry.Text(R.string.selinux_copy_row_cpu)
            SelinuxAvcCopyKey.ROW_ROUNDS -> CopyEntry.Text(R.string.selinux_copy_row_rounds)
            SelinuxAvcCopyKey.ROW_RATE_A -> CopyEntry.Text(R.string.selinux_copy_row_rate_a)
            SelinuxAvcCopyKey.ROW_RATE_B -> CopyEntry.Text(R.string.selinux_copy_row_rate_b)
            SelinuxAvcCopyKey.ROW_TIMING -> CopyEntry.Text(R.string.selinux_copy_row_timing)
            SelinuxAvcCopyKey.ROW_TIMING_NOTE -> CopyEntry.Text(R.string.selinux_copy_row_timing_note)
        }
    }
