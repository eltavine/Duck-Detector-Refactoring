// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.zygisk.domain.ProcfsTimingSample
import com.eltavine.duckdetector.features.zygisk.domain.ProcfsTimingState
import com.eltavine.duckdetector.features.zygisk.domain.StartupProcfsTiming
import com.eltavine.duckdetector.features.zygisk.domain.measurement

internal fun ProcfsTimingState.procfsText(): UiText = text(
    when (this) {
        ProcfsTimingState.OBSERVED -> ZygiskCopyKey.PROCFS_EARLIER
        ProcfsTimingState.NOT_OBSERVED -> ZygiskCopyKey.PROCFS_LATER
        ProcfsTimingState.INCONCLUSIVE -> ZygiskCopyKey.METHOD_SUMMARY_INCONCLUSIVE
        ProcfsTimingState.UNSUPPORTED -> ZygiskCopyKey.METHOD_SUMMARY_UNSUPPORTED
        ProcfsTimingState.PERMISSION_LIMITED -> ZygiskCopyKey.METHOD_SUMMARY_PERMISSION_LIMITED
        ProcfsTimingState.UNAVAILABLE -> ZygiskCopyKey.METHOD_SUMMARY_UNAVAILABLE
    },
)

internal fun StartupProcfsTiming.procfsLines(): List<UiText> {
    commonMissingReference?.let {
        return listOf(text(ZygiskCopyKey.PROCFS_MISSING_REFERENCE, count(it.errno)))
    }
    fun sample(value: ProcfsTimingSample?): UiText {
        if (value == null) return ProcfsTimingState.UNAVAILABLE.procfsText()
        val details = value.measurement()
        val state = value.state.procfsText()
        return if (details.isBlank()) state else text(ZygiskCopyKey.PROCFS_SAMPLE, nested(state), raw(details))
    }
    fun pair(key: ZygiskCopyKey, group: List<ProcfsTimingSample>) =
        text(key, nested(sample(group.getOrNull(0))), nested(sample(group.getOrNull(1))))

    return listOf(
        text(ZygiskCopyKey.PROCFS_HEADER),
        pair(ZygiskCopyKey.PROCFS_ORDINARY, ordinary),
        pair(ZygiskCopyKey.PROCFS_ISOLATED, plain),
        pair(ZygiskCopyKey.PROCFS_APP_ZYGOTE, appZygote),
        text(ZygiskCopyKey.PROCFS_LIMITS),
    )
}
