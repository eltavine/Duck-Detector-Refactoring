// SPDX-License-Identifier: Apache-2.0
package com.eltavine.duckdetector.features.dangerousapps.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusDebugPackages
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusQueryScope
import com.eltavine.duckdetector.features.dangerousapps.domain.OplusSettingState
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsDetailRowModel

internal const val OPLUS_MATCH = "Monitored name in Oplus records"
internal const val OPLUS_MISMATCH = "Package visibility mismatch"
internal const val OPLUS_INCOMPLETE = "Oplus package check incomplete"
internal const val OPLUS_RECORD_DETAIL =
    "Oplus records may be stale. A name alone confirms neither installation nor hiding."
internal const val OPLUS_DIFFERENCE_DETAIL =
    "PackageManager could not find a recorded name. Stale records, profile boundaries or filtering can explain the difference."
internal const val OPLUS_INCOMPLETE_DETAIL =
    "The Oplus record or its visibility comparison could not be fully evaluated."

internal fun OplusDebugPackages.methodRows(): List<DangerousAppsDetailRowModel> = buildList {
    val info = DetectorStatus.info(InfoKind.SUPPORT)
    val matched = matchedPackages.isNotEmpty()
    val value = when (state) {
        OplusSettingState.NOT_COLLECTED -> "Not collected"
        OplusSettingState.UNSUPPORTED -> "Unsupported"
        OplusSettingState.EMPTY -> "Not evaluated"
        OplusSettingState.PERMISSION_DENIED -> "Access denied"
        OplusSettingState.UNAVAILABLE -> "Unavailable"
        OplusSettingState.INVALID, OplusSettingState.UNSTABLE -> "Inconclusive"
        OplusSettingState.TOO_LARGE -> "Size limit exceeded"
        OplusSettingState.AVAILABLE -> if (matched) OPLUS_MATCH else "Observed"
    }
    add(DangerousAppsDetailRowModel(
        "Oplus · Settings.Secure.debug_package", value,
        if (matched) DetectorStatus.warning() else info,
        when {
            state == OplusSettingState.UNSTABLE -> limits.joinToString()
            state != OplusSettingState.AVAILABLE -> null
            matched -> "$OPLUS_RECORD_DETAIL\n${matchedPackages.joinToString()}"
            else -> OPLUS_RECORD_DETAIL
        },
    ))
    if (state != OplusSettingState.AVAILABLE) return@buildList

    val comparison = when {
        visibilityMismatch -> OPLUS_MISMATCH
        missingCount > 0 -> "Inconclusive"
        limits.isNotEmpty() -> "Partially evaluated"
        comparedCount == 0 -> "Not evaluated"
        else -> "Consistent in evaluated scope"
    }
    add(DangerousAppsDetailRowModel(
        "debug_package × PackageManager", comparison,
        if (visibilityMismatch) DetectorStatus.warning() else info,
        buildString {
            append(if (scope == OplusQueryScope.FULL) "getInstalledPackages + getPackageInfo" else "<queries> + getPackageInfo")
            append(" · compared=$comparedCount · unresolved=$missingCount")
            if (missingTargets.isNotEmpty()) append("\n${missingTargets.joinToString()}")
            if (missingCount > 0) append("\n$OPLUS_DIFFERENCE_DETAIL")
            if (limits.isNotEmpty()) append("\n${limits.joinToString()}")
        },
    ))
}
