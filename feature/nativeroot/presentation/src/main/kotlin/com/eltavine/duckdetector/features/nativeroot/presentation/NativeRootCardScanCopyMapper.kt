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
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootReport
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootStage
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootDetailRowCopy
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootDetailRowModel

private fun arg(value: Any): TextArg = when (value) {
    is TextArg -> value
    is UiText -> TextArg.Nested(value)
    else -> TextArg.Literal(value.toString())
}
private fun m(key: NativeRootCopyId, vararg args: Any): UiText = UiText.Message(key, args.map(::arg))
private fun lit(value: String): UiText = UiText.Literal(value)
private fun n(value: Any): UiText = lit(value.toString())

private val placeholderLabels = listOf(
    NativeRootCopyId.SCAN_PATHS_CHECKED, NativeRootCopyId.SCAN_PATH_HITS, NativeRootCopyId.SCAN_PROC_CHECKED,
    NativeRootCopyId.SCAN_PROC_DENIED, NativeRootCopyId.SCAN_PROC_HITS, NativeRootCopyId.SCAN_SELF_CONTEXT,
    NativeRootCopyId.SCAN_SELF_DRIVER_FDS, NativeRootCopyId.SCAN_SELF_WRAPPER_FDS, NativeRootCopyId.SCAN_MAIN_MNT_NS,
    NativeRootCopyId.SCAN_ISOLATED_MNT_NS, NativeRootCopyId.SCAN_MOUNT_DRIFT_HITS, NativeRootCopyId.SCAN_MOUNT_ANCHOR_DRIFTS,
    NativeRootCopyId.SCAN_PROC_MOUNT_VIEWS, NativeRootCopyId.SCAN_PROC_VIEW_EXPECTED, NativeRootCopyId.SCAN_PROC_VIEW_PIDS,
    NativeRootCopyId.SCAN_MANAGER_PACKAGE, NativeRootCopyId.SCAN_MANAGER_TRAITS, NativeRootCopyId.SCAN_THRONE_HUNT,
    NativeRootCopyId.SCAN_THRONE_HUNT_COUNTERS, NativeRootCopyId.SCAN_CGROUP_PATHS, NativeRootCopyId.SCAN_CGROUP_VISIBLE,
    NativeRootCopyId.SCAN_CGROUP_PROC, NativeRootCopyId.SCAN_CGROUP_DENIED, NativeRootCopyId.SCAN_CGROUP_HITS,
    NativeRootCopyId.SCAN_KERNEL_SOURCES, NativeRootCopyId.SCAN_KERNEL_HITS, NativeRootCopyId.SCAN_PROPERTIES_CHECKED,
    NativeRootCopyId.SCAN_PROPERTY_HITS, NativeRootCopyId.SCAN_TEMP_ROOT_CHECKED, NativeRootCopyId.SCAN_TEMP_ROOT_HITS,
    NativeRootCopyId.SCAN_NATIVE_LIBRARY,
)

private fun readyScanCopies(report: NativeRootReport): List<NativeRootDetailRowCopy> {
    val diagnostics = lit(buildThroneHuntDiagnostics(report))
    return buildList {
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_PATHS_CHECKED),
            value = if (report.pathDeniedCount > 0) m(
                NativeRootCopyId.SCAN_PATHS_WITH_DENIED,
                TextArg.Literal(report.pathCheckCount.toString()),
                TextArg.Literal(report.pathDeniedCount.toString()),
            ) else n(report.pathCheckCount),
        ))
        add(NativeRootDetailRowCopy(label = m(NativeRootCopyId.SCAN_PATH_HITS), value = n(report.pathHitCount)))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_PROC_CHECKED),
            value = if (report.nativeAvailable) n(report.processCheckedCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_PROC_DENIED),
            value = if (report.nativeAvailable) n(report.processDeniedCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_PROC_HITS),
            value = if (report.nativeAvailable) n(report.processHitCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_SELF_CONTEXT),
            value = when {
                report.selfContext.isNotBlank() -> lit(report.selfContext)
                report.nativeAvailable -> m(NativeRootCopyId.VALUE_UNAVAILABLE)
                else -> m(NativeRootCopyId.VALUE_NA)
            },
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_SELF_DRIVER_FDS),
            value = if (report.nativeAvailable) n(report.selfKsuDriverFdCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_SELF_WRAPPER_FDS),
            value = if (report.nativeAvailable) n(report.selfKsuFdwrapperFdCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_MAIN_MNT_NS),
            value = if (report.mainMountNamespaceInode.isBlank()) m(NativeRootCopyId.VALUE_UNAVAILABLE) else lit(report.mainMountNamespaceInode),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_ISOLATED_MNT_NS),
            value = when {
                report.isolatedMountNamespaceInode.isNotBlank() -> lit(report.isolatedMountNamespaceInode)
                report.isolatedMountProbeAvailable -> m(NativeRootCopyId.VALUE_UNAVAILABLE)
                else -> m(NativeRootCopyId.VALUE_NA)
            },
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_MOUNT_DRIFT_HITS),
            value = if (report.isolatedMountProbeAvailable) n(report.mountDriftSignalCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_MOUNT_ANCHOR_DRIFTS),
            value = if (report.isolatedMountProbeAvailable) n(report.mountAnchorDriftCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_MANAGER_PACKAGE),
            value = when {
                report.ksuManagerPackagePresent -> m(NativeRootCopyId.VALUE_PRESENT)
                report.ksuManagerVisibilityRestricted -> m(NativeRootCopyId.VALUE_SCOPED)
                report.ksuManagerVisibilityUnknown -> m(NativeRootCopyId.VALUE_UNAVAILABLE)
                else -> m(NativeRootCopyId.VALUE_CLEAN)
            },
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_MANAGER_TRAITS),
            value = if (report.ksuManagerPackagePresent) m(
                NativeRootCopyId.SCAN_MANAGER_TRAITS_VALUE,
                TextArg.Literal(report.ksuManagerTraitHitCount.toString()),
            ) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_THRONE_HUNT),
            value = when {
                report.ksuThroneHuntWatchDenied -> m(NativeRootCopyId.SCAN_HUNT_WATCH_DENIED)
                !report.ksuThroneHuntAvailable || !report.ksuThroneHuntStimulusApplied ->
                    lit(report.ksuThroneHuntFailureStage)
                report.ksuThroneHuntHitCount > 0 -> m(
                    NativeRootCopyId.SCAN_HUNT_OPEN_ACCESS,
                    n(report.ksuThroneHuntOpenCount),
                    n(report.ksuThroneHuntAccessCount),
                )
                else -> m(NativeRootCopyId.SCAN_HUNT_NO_EVENTS)
            },
            detail = m(
                NativeRootCopyId.SCAN_HUNT_DETAIL,
                lit(report.ksuThroneHuntCollectionOutcome),
                n(report.ksuThroneHuntBaselineHitCount),
            ),
            hiddenCopyText = diagnostics,
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_THRONE_HUNT_COUNTERS),
            value = m(
                NativeRootCopyId.SCAN_HUNT_COUNTERS,
                n(report.ksuThroneHuntOpenCount),
                n(report.ksuThroneHuntAccessCount),
                n(report.ksuThroneHuntRawEventCount),
                n(report.ksuThroneHuntInvalidEventCount),
                n(report.ksuThroneHuntBaselineHitCount),
            ),
            detail = m(
                NativeRootCopyId.SCAN_HUNT_COUNTER_DETAIL,
                n(report.ksuThroneHuntWatchDescriptor),
                lit(report.ksuThroneHuntFailureStage),
            ),
            hiddenCopyText = diagnostics,
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_CGROUP_PATHS),
            value = if (report.cgroupAvailable) n(report.cgroupPathCheckCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_CGROUP_VISIBLE),
            value = if (report.cgroupAvailable) n(report.cgroupAccessiblePathCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_CGROUP_PROC),
            value = if (report.cgroupAvailable) n(report.cgroupProcessCheckedCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_CGROUP_DENIED),
            value = if (report.cgroupAvailable) n(report.cgroupProcDeniedCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_CGROUP_HITS),
            value = if (report.cgroupAvailable) n(report.cgroupHitCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_KERNEL_SOURCES),
            value = if (report.nativeAvailable) n(report.kernelSourceCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_KERNEL_HITS),
            value = if (report.nativeAvailable) n(report.kernelHitCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_PROPERTIES_CHECKED),
            value = if (report.nativeAvailable) n(report.propertyCheckCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_PROPERTY_HITS),
            value = if (report.nativeAvailable) n(report.propertyHitCount) else m(NativeRootCopyId.VALUE_NA),
        ))
        add(NativeRootDetailRowCopy(label = m(NativeRootCopyId.SCAN_TEMP_ROOT_CHECKED), value = n(report.tempRootArtifactCheckCount)))
        add(NativeRootDetailRowCopy(label = m(NativeRootCopyId.SCAN_TEMP_ROOT_HITS), value = n(report.tempRootArtifactHitCount)))
        add(NativeRootDetailRowCopy(
            label = m(NativeRootCopyId.SCAN_NATIVE_LIBRARY),
            value = if (report.nativeAvailable) m(NativeRootCopyId.VALUE_LOADED) else m(NativeRootCopyId.VALUE_UNAVAILABLE),
        ))
    }
}

internal fun typedScanRows(rows: List<NativeRootDetailRowModel>, report: NativeRootReport): List<NativeRootDetailRowModel> {
    if (report.stage != NativeRootStage.READY) {
        val valueKey = if (report.stage == NativeRootStage.FAILED) NativeRootCopyId.VALUE_ERROR else NativeRootCopyId.VALUE_PENDING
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
