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
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.domain.hasReducedCoverage
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import com.eltavine.duckdetector.features.lsposed.presentation.copy.toUiText
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedDetailRowModel

internal fun buildScanRows(report: LSPosedReport): List<LSPosedDetailRowModel> {
    return when (report.stage) {
        LSPosedStage.LOADING -> ScanRow.entries.map {
            it.placeholder(
                DetectorStatus.info(InfoKind.SUPPORT),
                "Pending",
                lsposedText(LSPosedCopyKey.VALUE_PENDING),
            )
        }

        LSPosedStage.FAILED -> ScanRow.entries.map {
            it.placeholder(
                DetectorStatus.info(InfoKind.ERROR),
                "Error",
                lsposedText(LSPosedCopyKey.VALUE_ERROR),
            )
        }

        LSPosedStage.READY -> listOf(
            LSPosedDetailRowModel(
                label = ScanRow.DANGER_SIGNALS.label,
                value = report.dangerSignalCount.toString(),
                status = when {
                    report.dangerSignalCount > 0 -> DetectorStatus.danger()
                    report.hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
                    else -> DetectorStatus.allClear()
                },
                copy = ScanRow.DANGER_SIGNALS.copyRow(lsposedLiteral(report.dangerSignalCount.toString())),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.REVIEW_SIGNALS.label,
                value = report.warningSignalCount.toString(),
                status = when {
                    report.warningSignalCount > 0 -> DetectorStatus.warning()
                    report.hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
                    else -> DetectorStatus.allClear()
                },
                copy = ScanRow.REVIEW_SIGNALS.copyRow(lsposedLiteral(report.warningSignalCount.toString())),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.CLASS_HITS.label,
                value = report.classHitCount.toString(),
                status = if (report.classHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
                copy = ScanRow.CLASS_HITS.copyRow(lsposedLiteral(report.classHitCount.toString())),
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
                copy = ScanRow.CLASS_LOADER_HITS.copyRow(lsposedLiteral(report.classLoaderHitCount.toString())),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.BRIDGE_FIELD_HITS.label,
                icon = ScanRow.BRIDGE_FIELD_HITS.icon,
                value = report.bridgeFieldHitCount.toString(),
                status = if (report.bridgeFieldHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
                copy = ScanRow.BRIDGE_FIELD_HITS.copyRow(lsposedLiteral(report.bridgeFieldHitCount.toString())),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.STACK_HITS.label,
                icon = ScanRow.STACK_HITS.icon,
                value = report.stackHitCount.toString(),
                status = if (report.stackHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
                copy = ScanRow.STACK_HITS.copyRow(lsposedLiteral(report.stackHitCount.toString())),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.CALLBACK_HITS.label,
                value = report.callbackHitCount.toString(),
                status = if (report.callbackHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
                copy = ScanRow.CALLBACK_HITS.copyRow(lsposedLiteral(report.callbackHitCount.toString())),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.BINDER_HITS.label,
                value = report.binderHitCount.toString(),
                status = if (report.binderHitCount > 0) DetectorStatus.danger() else DetectorStatus.allClear(),
                copy = ScanRow.BINDER_HITS.copyRow(lsposedLiteral(report.binderHitCount.toString())),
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
                copy = ScanRow.RUNTIME_ARTIFACT_HITS.copyRow(
                    lsposedLiteral(report.runtimeArtifactHitCount.toString()),
                ),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.RUNTIME_ARTIFACTS_AVAILABILITY.label,
                value = if (report.runtimeArtifactAvailable) "Checked" else "Unavailable",
                status = if (report.runtimeArtifactAvailable) DetectorStatus.allClear() else DetectorStatus.info(
                    InfoKind.SUPPORT
                ),
                copy = ScanRow.RUNTIME_ARTIFACTS_AVAILABILITY.copyRow(
                    checkedCopy(report.runtimeArtifactAvailable),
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
                copy = ScanRow.LOGCAT_HITS.copyRow(lsposedLiteral(report.logcatHitCount.toString())),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.LOGCAT_AVAILABILITY.label,
                value = if (report.logcatAvailable) "Checked" else "Unavailable",
                status = if (report.logcatAvailable) DetectorStatus.allClear() else DetectorStatus.info(
                    InfoKind.SUPPORT
                ),
                copy = ScanRow.LOGCAT_AVAILABILITY.copyRow(checkedCopy(report.logcatAvailable)),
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
                copy = ScanRow.DIRTY_POLICY_HITS.copyRow(lsposedLiteral(report.policySignalCount.toString())),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.DIRTY_POLICY_AVAILABILITY.label,
                icon = ScanRow.DIRTY_POLICY_AVAILABILITY.icon,
                value = if (report.dirtyPolicyAvailable) "Checked" else "Unavailable",
                status = if (report.dirtyPolicyAvailable) DetectorStatus.allClear() else DetectorStatus.info(
                    InfoKind.SUPPORT
                ),
                copy = ScanRow.DIRTY_POLICY_AVAILABILITY.copyRow(
                    checkedCopy(report.dirtyPolicyAvailable),
                ),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.MANAGER_PACKAGES.label,
                icon = ScanRow.MANAGER_PACKAGES.icon,
                value = report.managerPackageCount.toString(),
                status = if (report.managerPackageCount > 0)
                    DetectorStatus.warning() else DetectorStatus.allClear(),
                copy = ScanRow.MANAGER_PACKAGES.copyRow(lsposedLiteral(report.managerPackageCount.toString())),
            ),
            LSPosedDetailRowModel(
                label = ScanRow.MODULE_APPS.label,
                value = report.moduleAppCount.toString(),
                status = if (report.moduleAppCount > 0)
                    DetectorStatus.warning() else DetectorStatus.allClear(),
                copy = ScanRow.MODULE_APPS.copyRow(lsposedLiteral(report.moduleAppCount.toString())),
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
                copy = ScanRow.NATIVE_MAPS.copyRow(
                    if (report.nativeMapsAvailable || report.nativeMapsHitCount > 0) {
                        lsposedLiteral(report.nativeMapsHitCount.toString())
                    } else {
                        lsposedText(LSPosedCopyKey.VALUE_NA)
                    },
                ),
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
                copy = ScanRow.NATIVE_HEAP.copyRow(
                    value = if (report.nativeHeapAvailable || report.nativeHeapHitCount > 0) {
                        fractionCopy(report.nativeHeapHitCount, report.nativeHeapScannedRegions)
                    } else {
                        lsposedText(LSPosedCopyKey.VALUE_NA)
                    },
                    detail = report.runtimeHeap.describeHeapSampleCopy(
                        LSPosedRuntimeCopyKey.RT_HEAP_LABEL_RUNTIME_SCAN,
                    ),
                ),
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
                copy = ScanRow.NATIVE_ART_CLASSLOADERS.copyRow(
                    if (report.nativeArtClassLoaderAvailable) {
                        lsposedText(
                            LSPosedCopyKey.SCAN_ART_GAP,
                            lsposedLiteral(report.nativeArtClassLoaderCount.toString()),
                            lsposedLiteral(report.classLoaderCensus.censusGapCount.toString()),
                        )
                    } else {
                        lsposedText(LSPosedCopyKey.VALUE_NA)
                    },
                ),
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
                copy = ScanRow.HEAP_ASSESSMENT.copyRow(
                    value = report.heapAssessment.classification.copyLabel(),
                    detail = heapAssessmentDetailCopy(report),
                ),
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
                copy = ScanRow.EARLY_HEAP.copyRow(
                    value = when {
                        !report.earlyHeap.captured -> lsposedText(LSPosedCopyKey.VALUE_NOT_CAPTURED)
                        report.earlyHeap.available || report.earlyHeap.hitCount > 0 ->
                            fractionCopy(report.earlyHeap.hitCount, report.earlyHeap.scannedRegions)
                        else -> lsposedText(LSPosedCopyKey.VALUE_NA)
                    },
                    detail = report.earlyHeap.describeHeapSampleCopy(
                        LSPosedRuntimeCopyKey.RT_HEAP_LABEL_EARLY_CAPTURE,
                    ),
                ),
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
                copy = ScanRow.PACKAGE_VISIBILITY.copyRow(report.packageVisibility.copyLabel()),
            ),
        )
    }
}

private fun checkedCopy(checked: Boolean): UiText = lsposedText(
    if (checked) LSPosedCopyKey.VALUE_CHECKED else LSPosedCopyKey.VALUE_UNAVAILABLE,
)

private fun fractionCopy(hits: Int, scannedRegions: Int): UiText = lsposedText(
    LSPosedCopyKey.SCAN_HEAP_FRACTION,
    lsposedLiteral(hits.toString()),
    lsposedLiteral(scannedRegions.toString()),
)

private fun heapAssessmentDetailCopy(report: LSPosedReport): UiText {
    val assessment = report.heapAssessment
    val reasoning = assessment.reasoningCopy?.toUiText() ?: lsposedLiteral(assessment.reasoning)
    val confidence = assessment.confidence.copyLabel()
    val shared = lsposedLiteral(assessment.sharedSignatures.size.toString())
    return if (assessment.supportingSignalIds.isEmpty()) {
        lsposedText(LSPosedCopyKey.HEAP_ASSESSMENT_DETAIL, reasoning, confidence, shared)
    } else {
        lsposedText(
            LSPosedCopyKey.HEAP_ASSESSMENT_DETAIL_IDS,
            reasoning,
            confidence,
            shared,
            lsposedLiteral(assessment.supportingSignalIds.joinToString()),
        )
    }
}
