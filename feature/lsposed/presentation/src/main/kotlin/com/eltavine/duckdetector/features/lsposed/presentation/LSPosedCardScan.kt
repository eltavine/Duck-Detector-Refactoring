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

package com.eltavine.duckdetector.features.lsposed.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapClassification
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.domain.hasReducedCoverage
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedDetailRowModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedRowIcon

internal fun buildScanRows(report: LSPosedReport): List<LSPosedDetailRowModel> {
    return when (report.stage) {
        LSPosedStage.LOADING -> ScanRow.entries.map { it.placeholder(DetectorStatus.info(InfoKind.SUPPORT), "Pending") }

        LSPosedStage.FAILED -> ScanRow.entries.map { it.placeholder(DetectorStatus.info(InfoKind.ERROR), "Error") }

        LSPosedStage.READY -> listOf(
            LSPosedDetailRowModel(
                label = ScanRow.DANGER_SIGNALS.label,
                value = report.dangerSignalCount.toString(),
                status = when {
                    report.dangerSignalCount > 0 -> DetectorStatus.danger()
                    report.hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
                    else -> DetectorStatus.allClear()
                },
            ),
            LSPosedDetailRowModel(
                label = ScanRow.REVIEW_SIGNALS.label,
                value = report.warningSignalCount.toString(),
                status = when {
                    report.warningSignalCount > 0 -> DetectorStatus.warning()
                    report.hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
                    else -> DetectorStatus.allClear()
                },
            ),
            LSPosedDetailRowModel(
                label = ScanRow.CLASS_HITS.label,
                value = report.classHitCount.toString(),
                status = if (report.classHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.CLASS_LOADER_HITS.label,
                value = report.classLoaderHitCount.toString(),
                status = when {
                    report.signals.any {
                        it.probe == LSPosedProbe.CLASS_LOADER &&
                                it.severity == LSPosedSignalSeverity.DANGER
                    } -> DetectorStatus.danger()

                    report.classLoaderHitCount > 0 -> DetectorStatus.warning()
                    else -> DetectorStatus.allClear()
                },
            ),
            LSPosedDetailRowModel(
                label = ScanRow.BRIDGE_FIELD_HITS.label,
                icon = ScanRow.BRIDGE_FIELD_HITS.icon,
                value = report.bridgeFieldHitCount.toString(),
                status = if (report.bridgeFieldHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.STACK_HITS.label,
                icon = ScanRow.STACK_HITS.icon,
                value = report.stackHitCount.toString(),
                status = if (report.stackHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.CALLBACK_HITS.label,
                value = report.callbackHitCount.toString(),
                status = if (report.callbackHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.BINDER_HITS.label,
                value = report.binderHitCount.toString(),
                status = if (report.binderHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.RUNTIME_ARTIFACT_HITS.label,
                value = report.runtimeArtifactHitCount.toString(),
                status = when {
                    report.signals.any {
                        it.probe == LSPosedProbe.RUNTIME_ARTIFACT &&
                                it.severity == LSPosedSignalSeverity.DANGER
                    } -> DetectorStatus.danger()

                    report.runtimeArtifactHitCount > 0 -> DetectorStatus.warning()
                    report.runtimeArtifactAvailable -> DetectorStatus.allClear()
                    else -> DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
            LSPosedDetailRowModel(
                label = ScanRow.RUNTIME_ARTIFACTS_AVAILABILITY.label,
                value = if (report.runtimeArtifactAvailable) "Checked" else "Unavailable",
                status = if (report.runtimeArtifactAvailable) DetectorStatus.allClear() else DetectorStatus.info(
                    InfoKind.SUPPORT
                ),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.LOGCAT_HITS.label,
                value = report.logcatHitCount.toString(),
                status = when {
                    report.signals.any {
                        it.probe == LSPosedProbe.LOGCAT &&
                                it.severity == LSPosedSignalSeverity.DANGER
                    } -> DetectorStatus.danger()

                    report.signals.any {
                        it.probe == LSPosedProbe.LOGCAT &&
                            it.severity == LSPosedSignalSeverity.WARNING
                    } -> DetectorStatus.warning()
                    report.logcatHitCount > 0 -> DetectorStatus.warning()
                    report.logcatAvailable -> DetectorStatus.allClear()
                    else -> DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
            LSPosedDetailRowModel(
                label = ScanRow.LOGCAT_AVAILABILITY.label,
                value = if (report.logcatAvailable) "Checked" else "Unavailable",
                status = if (report.logcatAvailable) DetectorStatus.allClear() else DetectorStatus.info(
                    InfoKind.SUPPORT
                ),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.DIRTY_POLICY_HITS.label,
                icon = ScanRow.DIRTY_POLICY_HITS.icon,
                value = report.policySignalCount.toString(),
                status = when {
                    report.signals.any {
                        it.group == LSPosedSignalGroup.POLICY &&
                            it.severity == LSPosedSignalSeverity.DANGER
                    } -> DetectorStatus.danger()

                    report.signals.any {
                        it.group == LSPosedSignalGroup.POLICY &&
                            it.severity == LSPosedSignalSeverity.WARNING
                    } -> DetectorStatus.warning()
                    report.policySignalCount > 0 -> DetectorStatus.warning()
                    report.dirtyPolicyAvailable -> DetectorStatus.allClear()
                    else -> DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
            LSPosedDetailRowModel(
                label = ScanRow.DIRTY_POLICY_AVAILABILITY.label,
                icon = ScanRow.DIRTY_POLICY_AVAILABILITY.icon,
                value = if (report.dirtyPolicyAvailable) "Checked" else "Unavailable",
                status = if (report.dirtyPolicyAvailable) DetectorStatus.allClear() else DetectorStatus.info(
                    InfoKind.SUPPORT
                ),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.MANAGER_PACKAGES.label,
                icon = ScanRow.MANAGER_PACKAGES.icon,
                value = report.managerPackageCount.toString(),
                status = if (report.managerPackageCount > 0)
                    DetectorStatus.warning() else DetectorStatus.allClear(),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.MODULE_APPS.label,
                value = report.moduleAppCount.toString(),
                status = if (report.moduleAppCount > 0)
                    DetectorStatus.warning() else DetectorStatus.allClear(),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.NATIVE_MAPS.label,
                value = if (report.nativeMapsAvailable || report.nativeMapsHitCount > 0) {
                    report.nativeMapsHitCount.toString()
                } else {
                    "N/A"
                },
                status = when {
                    report.nativeMapsHitCount > 0 -> DetectorStatus.danger()
                    report.nativeMapsAvailable -> DetectorStatus.allClear()
                    else -> DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
            LSPosedDetailRowModel(
                label = ScanRow.NATIVE_HEAP.label,
                icon = ScanRow.NATIVE_HEAP.icon,
                canExportHeap = true,
                value = if (report.nativeHeapAvailable || report.nativeHeapHitCount > 0) {
                    "${report.nativeHeapHitCount}/${report.nativeHeapScannedRegions}"
                } else {
                    "N/A"
                },
                status = report.heapStatus(),
                detail = report.runtimeHeap.describeHeapSample("Runtime scan"),
                detailMonospace = true,
            ),
            LSPosedDetailRowModel(
                label = ScanRow.NATIVE_ART_CLASSLOADERS.label,
                icon = ScanRow.NATIVE_ART_CLASSLOADERS.icon,
                value = if (report.nativeArtClassLoaderAvailable) {
                    "${report.nativeArtClassLoaderCount} (${report.classLoaderCensus.censusGapCount} unmatched)"
                } else "N/A",
                status = when {
                    !report.nativeArtClassLoaderAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
                    report.signals.any {
                        it.probe == LSPosedProbe.ART_CLASSLOADER &&
                            it.severity == LSPosedSignalSeverity.DANGER
                    } -> DetectorStatus.danger()
                    report.nativeArtClassLoaderHitCount > 0 -> DetectorStatus.warning()
                    report.classLoaderCensus.censusGapCount > 0 ->
                        DetectorStatus(DetectionSeverity.INFO)
                    else -> DetectorStatus.allClear()
                },
            ),
            LSPosedDetailRowModel(
                label = ScanRow.HEAP_ASSESSMENT.label,
                icon = ScanRow.HEAP_ASSESSMENT.icon,
                canExportHeap = true,
                value = report.heapAssessment.classification.label,
                status = report.heapAssessmentStatus(),
                detail = buildString {
                    append(report.heapAssessment.reasoning)
                    appendLine()
                    append("Evidence: ")
                    append(report.heapAssessment.confidence.label)
                    append("; shared signatures: ")
                    append(report.heapAssessment.sharedSignatures.size)
                    if (report.heapAssessment.supportingSignalIds.isNotEmpty()) {
                        append("; independent signal IDs: ")
                        append(report.heapAssessment.supportingSignalIds.joinToString())
                    }
                },
            ),
            LSPosedDetailRowModel(
                label = ScanRow.EARLY_HEAP.label,
                icon = ScanRow.EARLY_HEAP.icon,
                canExportHeap = true,
                value = when {
                    !report.earlyHeap.captured -> "Not captured"
                    report.earlyHeap.available || report.earlyHeap.hitCount > 0 ->
                        "${report.earlyHeap.hitCount}/${report.earlyHeap.scannedRegions}"
                    else -> "N/A"
                },
                status = when {
                    report.earlyHeap.captured && report.earlyHeap.hitCount > 0 ->
                        when (report.heapAssessment.heapSeverity) {
                            LSPosedSignalSeverity.DANGER -> DetectorStatus.danger()
                            LSPosedSignalSeverity.WARNING -> DetectorStatus.warning()
                            else -> DetectorStatus.info(InfoKind.SUPPORT)
                        }
                    report.earlyHeap.captured && report.earlyHeap.available &&
                        report.earlyHeap.coverageKnown && report.earlyHeap.coverageComplete ->
                        DetectorStatus.allClear()
                    else -> DetectorStatus.info(InfoKind.SUPPORT)
                },
                detail = report.earlyHeap.describeHeapSample("NativeActivity startup capture"),
                detailMonospace = true,
            ),
            LSPosedDetailRowModel(
                label = ScanRow.PACKAGE_VISIBILITY.label,
                icon = ScanRow.PACKAGE_VISIBILITY.icon,
                value = visibilityLabel(report.packageVisibility),
                status = when (report.packageVisibility) {
                    LSPosedPackageVisibility.FULL -> DetectorStatus.allClear()
                    LSPosedPackageVisibility.RESTRICTED -> DetectorStatus.info(InfoKind.SUPPORT)
                    LSPosedPackageVisibility.UNKNOWN -> DetectorStatus.info(InfoKind.ERROR)
                },
            ),
        )
    }
}

private fun LSPosedReport.heapStatus(): DetectorStatus = when {
    nativeHeapHitCount > 0 -> DetectorStatus.info(InfoKind.SUPPORT)
    runtimeHeap.coverageKnown && runtimeHeap.coverageComplete &&
        nativeHeapAvailable -> DetectorStatus.allClear()
    else -> DetectorStatus.info(InfoKind.SUPPORT)
}

private fun LSPosedReport.heapAssessmentStatus(): DetectorStatus = when {
    heapAssessment.heapSeverity == LSPosedSignalSeverity.DANGER -> DetectorStatus.danger()
    heapAssessment.heapSeverity == LSPosedSignalSeverity.WARNING -> DetectorStatus.warning()
    heapAssessment.classification == LSPosedHeapClassification.NO_EARLY_RESIDUE ->
        DetectorStatus.allClear()
    else -> DetectorStatus.info(InfoKind.SUPPORT)
}

private fun LSPosedHeapSample.describeHeapSample(label: String): String = buildString {
    append(label)
    if (phase.isNotEmpty()) {
        append(" (")
        append(phase)
        append(")")
    }
    append(": ")
    append(
        when {
            !captured -> "Not captured"
            !available -> "Incomplete / unavailable"
            else -> "Captured"
        }
    )
    append("; regions=")
    append(scannedRegions)
    append("; hits=")
    append(hitCount)
    append(" region(s); recorded evidence=")
    append(matches.size)
    if (coverageKnown) {
        append("; resident_read=")
        append(readBytes)
        append("/")
        append(residentBytes)
        append(" bytes")
        append("; mapped=")
        append(mappedBytes)
        append(" bytes")
        append("; resident_coverage=")
        append(if (coverageComplete) "complete" else "limited")
        append("; budget_exhausted=")
        append(budgetExhausted)
        append("; legacy-window fallback may read nonresident pages")
    }
    for ((index, match) in matches.withIndex()) {
        appendLine()
        append("Evidence #")
        append(index + 1)
        append(": ")
        if (match.identifier != null) {
            append("Complete candidate identifier: ")
            append(match.identifier)
        } else {
            append("Keyword only: ")
            append(match.keyword)
            append(" (full package/class name not recovered)")
        }
        appendLine()
        if (match.surroundingToken != null) {
            append("Contiguous token (diagnostic only): ").append(match.surroundingToken).appendLine()
        }
        append("Matched keyword: ").append(match.keyword).appendLine()
        append("Region: ").append(match.region).appendLine()
        append("Phase: ").append(match.phase)
        append(" | sample=").append(match.sample)
        append(" | offset=").append(match.regionOffset)
        append(" | startup-argument-like=").append(match.startupArgumentLike)
    }
}

/** The scan section's rows, in order, with the icon each row shows. */
private enum class ScanRow(val label: String, val icon: LSPosedRowIcon? = null) {
    DANGER_SIGNALS("Danger signals"),
    REVIEW_SIGNALS("Review signals"),
    CLASS_HITS("Class hits"),
    CLASS_LOADER_HITS("ClassLoader hits"),
    BRIDGE_FIELD_HITS("Bridge field hits", LSPosedRowIcon.BRIDGE),
    STACK_HITS("Stack hits", LSPosedRowIcon.HOOK),
    CALLBACK_HITS("Callback hits"),
    BINDER_HITS("Binder hits"),
    RUNTIME_ARTIFACT_HITS("Runtime artifact hits"),
    RUNTIME_ARTIFACTS_AVAILABILITY("Runtime artifacts availability"),
    LOGCAT_HITS("Logcat hits"),
    LOGCAT_AVAILABILITY("Logcat availability"),
    DIRTY_POLICY_HITS("Dirty policy hits", LSPosedRowIcon.POLICY),
    DIRTY_POLICY_AVAILABILITY("Dirty policy availability", LSPosedRowIcon.POLICY),
    MANAGER_PACKAGES("Manager packages", LSPosedRowIcon.PACKAGE),
    MODULE_APPS("Module apps"),
    NATIVE_MAPS("Native maps"),
    NATIVE_HEAP("Native heap", LSPosedRowIcon.MEMORY),
    NATIVE_ART_CLASSLOADERS("ART ClassLoaders", LSPosedRowIcon.MEMORY),
    HEAP_ASSESSMENT("Heap assessment", LSPosedRowIcon.MEMORY),
    EARLY_HEAP("Early heap", LSPosedRowIcon.MEMORY),
    PACKAGE_VISIBILITY("Package visibility", LSPosedRowIcon.PACKAGE),
    ;

    fun placeholder(status: DetectorStatus, value: String) =
        LSPosedDetailRowModel(label = label, value = value, status = status, icon = icon)
}
