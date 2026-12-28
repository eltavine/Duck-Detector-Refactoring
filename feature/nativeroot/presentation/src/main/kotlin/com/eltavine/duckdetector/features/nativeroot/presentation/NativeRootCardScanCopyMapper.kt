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

package com.eltavine.duckdetector.features.nativeroot.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootCopyKey
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootReport
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootStage
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootDetailRowCopy
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootDetailRowModel

private fun arg(value: Any): TextArg = when (value) {
    is TextArg -> value
    is UiText -> TextArg.Nested(value)
    else -> TextArg.Literal(value.toString())
}
private fun m(key: NativeRootCopyKey, vararg args: Any): UiText = UiText.Message(key, args.map(::arg))
private fun lit(value: String): UiText = UiText.Literal(value)
private fun n(value: Any): UiText = lit(value.toString())

private val placeholderLabels = listOf(
    NativeRootCopyKey.SCAN_PATHS_CHECKED, NativeRootCopyKey.SCAN_PATH_HITS, NativeRootCopyKey.SCAN_PROC_CHECKED,
    NativeRootCopyKey.SCAN_PROC_DENIED, NativeRootCopyKey.SCAN_PROC_HITS, NativeRootCopyKey.SCAN_SELF_CONTEXT,
    NativeRootCopyKey.SCAN_SELF_DRIVER_FDS, NativeRootCopyKey.SCAN_SELF_WRAPPER_FDS, NativeRootCopyKey.SCAN_MAIN_MNT_NS,
    NativeRootCopyKey.SCAN_ISOLATED_MNT_NS, NativeRootCopyKey.SCAN_MOUNT_DRIFT_HITS, NativeRootCopyKey.SCAN_MOUNT_ANCHOR_DRIFTS,
    NativeRootCopyKey.SCAN_PROC_MOUNT_VIEWS, NativeRootCopyKey.SCAN_PROC_VIEW_EXPECTED, NativeRootCopyKey.SCAN_PROC_VIEW_PIDS,
    NativeRootCopyKey.SCAN_MANAGER_PACKAGE, NativeRootCopyKey.SCAN_MANAGER_TRAITS, NativeRootCopyKey.SCAN_THRONE_HUNT,
    NativeRootCopyKey.SCAN_THRONE_HUNT_COUNTERS, NativeRootCopyKey.SCAN_CGROUP_PATHS, NativeRootCopyKey.SCAN_CGROUP_VISIBLE,
    NativeRootCopyKey.SCAN_CGROUP_PROC, NativeRootCopyKey.SCAN_CGROUP_DENIED, NativeRootCopyKey.SCAN_CGROUP_HITS,
    NativeRootCopyKey.SCAN_KERNEL_SOURCES, NativeRootCopyKey.SCAN_KERNEL_HITS, NativeRootCopyKey.SCAN_PROPERTIES_CHECKED,
    NativeRootCopyKey.SCAN_PROPERTY_HITS, NativeRootCopyKey.SCAN_TEMP_ROOT_CHECKED, NativeRootCopyKey.SCAN_TEMP_ROOT_HITS,
    NativeRootCopyKey.SCAN_NATIVE_LIBRARY,
)

private fun readyScanCopies(report: NativeRootReport): List<NativeRootDetailRowCopy> {
    val diagnostics = lit(buildThroneHuntDiagnostics(report))
    return buildList {
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_PATHS_CHECKED),
            value = if (report.pathDeniedCount > 0) m(
                NativeRootCopyKey.SCAN_PATHS_WITH_DENIED,
                TextArg.Literal(report.pathCheckCount.toString()),
                TextArg.Literal(report.pathDeniedCount.toString()),
            ) else n(report.pathCheckCount),
        ))
        add(NativeRootDetailRowCopy(label = m(NativeRootCopyKey.SCAN_PATH_HITS), value = n(report.pathHitCount)))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_PROC_CHECKED),
            value = if (report.nativeAvailable) n(report.processCheckedCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_PROC_DENIED),
            value = if (report.nativeAvailable) n(report.processDeniedCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_PROC_HITS),
            value = if (report.nativeAvailable) n(report.processHitCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_SELF_CONTEXT),
            value = when {
                report.selfContext.isNotBlank() -> lit(report.selfContext)
                report.nativeAvailable -> m(NativeRootCopyKey.VALUE_UNAVAILABLE)
                else -> m(NativeRootCopyKey.VALUE_NA)
            },
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_SELF_DRIVER_FDS),
            value = if (report.nativeAvailable) n(report.selfKsuDriverFdCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_SELF_WRAPPER_FDS),
            value = if (report.nativeAvailable) n(report.selfKsuFdwrapperFdCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_MAIN_MNT_NS),
            value = if (report.mainMountNamespaceInode.isBlank()) m(NativeRootCopyKey.VALUE_UNAVAILABLE) else lit(report.mainMountNamespaceInode),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_ISOLATED_MNT_NS),
            value = when {
                report.isolatedMountNamespaceInode.isNotBlank() -> lit(report.isolatedMountNamespaceInode)
                report.isolatedMountProbeAvailable -> m(NativeRootCopyKey.VALUE_UNAVAILABLE)
                else -> m(NativeRootCopyKey.VALUE_NA)
            },
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_MOUNT_DRIFT_HITS),
            value = if (report.isolatedMountProbeAvailable) n(report.mountDriftSignalCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_MOUNT_ANCHOR_DRIFTS),
            value = if (report.isolatedMountProbeAvailable) n(report.mountAnchorDriftCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_MANAGER_PACKAGE),
            value = when {
                report.ksuManagerPackagePresent -> m(NativeRootCopyKey.VALUE_PRESENT)
                report.ksuManagerVisibilityRestricted -> m(NativeRootCopyKey.VALUE_SCOPED)
                report.ksuManagerVisibilityUnknown -> m(NativeRootCopyKey.VALUE_UNAVAILABLE)
                else -> m(NativeRootCopyKey.VALUE_CLEAN)
            },
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_MANAGER_TRAITS),
            value = if (report.ksuManagerPackagePresent) m(
                NativeRootCopyKey.SCAN_MANAGER_TRAITS_VALUE,
                TextArg.Literal(report.ksuManagerTraitHitCount.toString()),
            ) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_THRONE_HUNT),
            value = when {
                report.ksuThroneHuntWatchDenied -> m(NativeRootCopyKey.SCAN_HUNT_WATCH_DENIED)
                !report.ksuThroneHuntAvailable || !report.ksuThroneHuntStimulusApplied ->
                    lit(report.ksuThroneHuntFailureStage)
                report.ksuThroneHuntHitCount > 0 -> m(
                    NativeRootCopyKey.SCAN_HUNT_OPEN_ACCESS,
                    n(report.ksuThroneHuntOpenCount),
                    n(report.ksuThroneHuntAccessCount),
                )
                else -> m(NativeRootCopyKey.SCAN_HUNT_NO_EVENTS)
            },
            detail = m(
                NativeRootCopyKey.SCAN_HUNT_DETAIL,
                lit(report.ksuThroneHuntCollectionOutcome),
                n(report.ksuThroneHuntBaselineHitCount),
            ),
            hiddenCopyText = diagnostics,
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_THRONE_HUNT_COUNTERS),
            value = m(
                NativeRootCopyKey.SCAN_HUNT_COUNTERS,
                n(report.ksuThroneHuntOpenCount),
                n(report.ksuThroneHuntAccessCount),
                n(report.ksuThroneHuntRawEventCount),
                n(report.ksuThroneHuntInvalidEventCount),
                n(report.ksuThroneHuntBaselineHitCount),
            ),
            detail = m(
                NativeRootCopyKey.SCAN_HUNT_COUNTER_DETAIL,
                n(report.ksuThroneHuntWatchDescriptor),
                lit(report.ksuThroneHuntFailureStage),
            ),
            hiddenCopyText = diagnostics,
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_CGROUP_PATHS),
            value = if (report.cgroupAvailable) n(report.cgroupPathCheckCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_CGROUP_VISIBLE),
            value = if (report.cgroupAvailable) n(report.cgroupAccessiblePathCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_CGROUP_PROC),
            value = if (report.cgroupAvailable) n(report.cgroupProcessCheckedCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_CGROUP_DENIED),
            value = if (report.cgroupAvailable) n(report.cgroupProcDeniedCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_CGROUP_HITS),
            value = if (report.cgroupAvailable) n(report.cgroupHitCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_KERNEL_SOURCES),
            value = if (report.nativeAvailable) n(report.kernelSourceCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_KERNEL_HITS),
            value = if (report.nativeAvailable) n(report.kernelHitCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_PROPERTIES_CHECKED),
            value = if (report.nativeAvailable) n(report.propertyCheckCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_PROPERTY_HITS),
            value = if (report.nativeAvailable) n(report.propertyHitCount) else m(NativeRootCopyKey.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(label = m(NativeRootCopyKey.SCAN_TEMP_ROOT_CHECKED), value = n(report.tempRootArtifactCheckCount)))
        add(NativeRootDetailRowCopy(label = m(NativeRootCopyKey.SCAN_TEMP_ROOT_HITS), value = n(report.tempRootArtifactHitCount)))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyKey.SCAN_NATIVE_LIBRARY),
            value = if (report.nativeAvailable) m(NativeRootCopyKey.VALUE_LOADED) else m(NativeRootCopyKey.VALUE_UNAVAILABLE),
        ))
    }
}

internal fun typedScanRows(rows: List<NativeRootDetailRowModel>, report: NativeRootReport): List<NativeRootDetailRowModel> {
    if (report.stage != NativeRootStage.READY) {
        val valueKey = if (report.stage == NativeRootStage.FAILED) NativeRootCopyKey.VALUE_ERROR else NativeRootCopyKey.VALUE_PENDING
        return rows.mapIndexed { index, row ->
            val key = placeholderLabels.getOrNull(index)
            row.copy(copy = NativeRootDetailRowCopy(label = key?.let { m(it) } ?: lit(row.label), value = m(valueKey)))
        }
    }
    val copies = readyScanCopies(report)
    return rows.mapIndexed { index, row ->
        row.copy(copy = copies.getOrNull(index) ?: NativeRootDetailRowCopy(label = lit(row.label), value = lit(row.value)))
    }
}