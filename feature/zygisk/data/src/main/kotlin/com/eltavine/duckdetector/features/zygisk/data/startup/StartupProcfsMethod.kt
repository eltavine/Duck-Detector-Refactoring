// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.zygisk.data.startup

import com.eltavine.duckdetector.features.zygisk.domain.ProcfsTimingSample
import com.eltavine.duckdetector.features.zygisk.domain.StartupProcfsTiming
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupReadObservation
import com.eltavine.duckdetector.features.zygisk.domain.measurement

internal fun ZygiskStartupReadObservation.procfsMethod(): ZygiskMethodResult {
    val timing = StartupProcfsTiming.from(this)
    fun List<ProcfsTimingSample>.rows() = (0..1).joinToString(" | ") { index ->
        val sample = getOrNull(index) ?: ProcfsTimingSample.Unavailable()
        val detail = sample.measurement()
        if (detail.isEmpty()) sample.state.label else "${sample.state.label} ($detail)"
    }

    return ZygiskMethodResult(
        method = ZygiskMethod.STARTUP_PROCFS_TIMING,
        summary = timing.state.label,
        outcome = ZygiskMethodOutcome.SUPPORT,
        detail = buildString {
            timing.commonMissingReference?.let {
                append("All six helpers lacked /proc/self/numa_maps (errno=${it.errno}). No timing comparison or score.")
                return@buildString
            }
            appendLine("AppComponentFactory · Δ = ctime(numa_maps) − ctime(maps). Inodes follow that order. A tie cannot establish order.")
            appendLine("Ordinary · ${timing.ordinary.rows()}")
            appendLine("Isolated · ${timing.plain.rows()}")
            appendLine("App Zygote · ${timing.appZygote.rows()}")
            append("Unscored. Lookup or directory enumeration can create an inode. Timing cannot establish a read or injection.")
        },
        copySemantic = ZygiskMethodSemantic.StartupProcfs(timing),
    )
}
