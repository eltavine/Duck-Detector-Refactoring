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

package com.eltavine.duckdetector.features.lsposed.data.probes

import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessProfile
import com.eltavine.duckdetector.capability.helperprocess.data.HelperProcessSnapshot
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.copy.localized
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

enum class LSPosedReadprocState { UNKNOWN, PRESENT, MISSING }

internal fun LSPosedZygotePermissionProbeResult.withIsolatedGroups(
    snapshot: HelperProcessSnapshot,
    expectedParent: Int,
): LSPosedZygotePermissionProbeResult {
    val groups = snapshot.supplementaryGids
    val failureCopy: LSPosedText? = when {
        !snapshot.available -> if (snapshot.errorDetail.isNotBlank()) lsposedLiteral(snapshot.errorDetail)
        else lsposedText(LSPosedRuntimeCopyKey.RT_ZYGOTE_GROUP_UNAVAILABLE)
        snapshot.profile != HelperProcessProfile.ISOLATED ->
            lsposedText(LSPosedRuntimeCopyKey.RT_ZYGOTE_GROUP_NOT_ISOLATED)
        expectedParent <= 1 || snapshot.parentPid != expectedParent ->
            lsposedText(LSPosedRuntimeCopyKey.RT_ZYGOTE_GROUP_PARENT_MISMATCH)
        groups == null -> lsposedText(LSPosedRuntimeCopyKey.RT_ZYGOTE_GROUP_GROUPS_UNREADABLE)
        else -> null
    }
    val failure = when {
        !snapshot.available -> snapshot.errorDetail.ifBlank { "Isolated group check unavailable" }
        snapshot.profile != HelperProcessProfile.ISOLATED -> "Group snapshot is not from an isolated process"
        expectedParent <= 1 || snapshot.parentPid != expectedParent -> "App and isolated helper have different zygote parents"
        groups == null -> "Isolated supplementary groups could not be read"
        else -> null
    }
    val state = when {
        failure != null -> LSPosedReadprocState.UNKNOWN
        3009 in groups.orEmpty() -> LSPosedReadprocState.PRESENT
        else -> LSPosedReadprocState.MISSING
    }
    val groupDetail = when (state) {
        LSPosedReadprocState.UNKNOWN -> "Isolated readproc: $failure"
        LSPosedReadprocState.PRESENT -> "Isolated readproc (GID 3009) is present. Groups: ${groups.orEmpty().sorted()}"
        LSPosedReadprocState.MISSING ->
            "The plain isolated helper is missing readproc (GID 3009). Groups: ${groups.orEmpty().sorted()}. " +
                "The reviewed AOSP system zygote path preserves this group. " +
                "This group difference does not prove ptrace or identify an injection framework."
    }
    val groupsText = lsposedLiteral(groups.orEmpty().sorted().toString())
    val groupDetailCopy = when (state) {
        LSPosedReadprocState.UNKNOWN -> lsposedText(
            LSPosedRuntimeCopyKey.RT_ZYGOTE_READPROC_UNKNOWN,
            failureCopy ?: lsposedLiteral(failure.orEmpty()),
        )
        LSPosedReadprocState.PRESENT ->
            lsposedText(LSPosedRuntimeCopyKey.RT_ZYGOTE_READPROC_PRESENT, groupsText)
        LSPosedReadprocState.MISSING ->
            lsposedText(LSPosedRuntimeCopyKey.RT_ZYGOTE_READPROC_MISSING, groupsText)
    }
    val groupSignals = if (state == LSPosedReadprocState.MISSING) {
        listOf(LSPosedSignal(
            id = "zygote_isolated_readproc_missing",
            probe = LSPosedProbe.ZYGOTE_PERMISSION,
            label = "Isolated readproc",
            value = "GID 3009 missing",
            group = LSPosedSignalGroup.RUNTIME,
            severity = LSPosedSignalSeverity.WARNING,
            detail = groupDetail,
        ).localized(
            LSPosedCopyKey.SL_ISOLATED_READPROC,
            value = lsposedText(LSPosedCopyKey.SV_GID_MISSING),
            detail = lsposedText(
                LSPosedCopyKey.SD_ZYGOTE_READPROC_MISSING,
                lsposedLiteral(groups.orEmpty().sorted().toString()),
            ),
        ))
    } else {
        emptyList()
    }
    return copy(
        signals = signals + groupSignals,
        available = available && state != LSPosedReadprocState.UNKNOWN,
        isolatedReadproc = state,
        detail = "$detail\n\n$groupDetail",
        detailCopy = lsposedText(
            LSPosedRuntimeCopyKey.RT_ZYGOTE_DETAIL_COMBINED,
            detailCopy ?: lsposedLiteral(detail),
            groupDetailCopy,
        ),
    )
}
