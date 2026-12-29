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
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import com.eltavine.duckdetector.features.lsposed.presentation.copy.toUiText
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedDetailRowModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedRowCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedRowIcon

internal fun buildRowsForGroup(
    report: LSPosedReport,
    group: LSPosedSignalGroup,
    fallbackLabel: String,
): List<LSPosedDetailRowModel> {
    return when (report.stage) {
        LSPosedStage.LOADING -> listOf(
            LSPosedDetailRowModel(
                label = fallbackLabel,
                value = "Pending",
                status = DetectorStatus.info(InfoKind.SUPPORT),
                icon = group.fallbackIcon(),
                copy = LSPosedRowCopy(
                    label = group.rowLabelCopy(),
                    value = lsposedText(LSPosedCopyKey.VALUE_PENDING),
                ),
            ),
        )

        LSPosedStage.FAILED -> listOf(
            LSPosedDetailRowModel(
                label = fallbackLabel,
                value = "Error",
                status = DetectorStatus.info(InfoKind.ERROR),
                icon = group.fallbackIcon(),
                copy = LSPosedRowCopy(
                    label = group.rowLabelCopy(),
                    value = lsposedText(LSPosedCopyKey.VALUE_ERROR),
                ),
            ),
        )

        LSPosedStage.READY -> {
            val rows = report.signals
                .filter { it.group == group }
                .map(::signalRow)
            if (rows.isNotEmpty()) {
                rows
            } else if (report.sectionUnavailable(group)) {
                listOf(
                    LSPosedDetailRowModel(
                        label = fallbackLabel,
                        value = if (group == LSPosedSignalGroup.PACKAGES) {
                            visibilityLabel(report.packageVisibility)
                        } else {
                            "Unavailable"
                        },
                        status = DetectorStatus.info(InfoKind.SUPPORT),
                        detail = "This LSPosed evidence slice was unavailable or scoped, so it is not treated as clean.",
                        icon = group.fallbackIcon(),
                        copy = LSPosedRowCopy(
                            label = group.rowLabelCopy(),
                            value = if (group == LSPosedSignalGroup.PACKAGES) {
                                report.packageVisibility.copyLabel()
                            } else {
                                lsposedText(LSPosedCopyKey.VALUE_UNAVAILABLE)
                            },
                            detail = lsposedText(LSPosedCopyKey.ROW_SLICE_UNAVAILABLE),
                        ),
                    ),
                )
            } else {
                listOf(
                    LSPosedDetailRowModel(
                        label = fallbackLabel,
                        value = "Clean",
                        status = DetectorStatus.allClear(),
                        detail = "No signal surfaced in this LSPosed evidence slice.",
                        icon = group.fallbackIcon(),
                        copy = LSPosedRowCopy(
                            label = group.rowLabelCopy(),
                            value = lsposedText(LSPosedCopyKey.VALUE_CLEAN),
                            detail = lsposedText(LSPosedCopyKey.ROW_NO_SIGNAL),
                        ),
                    ),
                )
            }
        }
    }
}

private fun signalRow(signal: LSPosedSignal): LSPosedDetailRowModel {
    return LSPosedDetailRowModel(
        label = signal.label,
        value = signal.value,
        status = signalStatus(signal),
        detail = signal.detail,
        detailMonospace = signal.detailMonospace,
        icon = signal.probe.rowIcon(),
        canExportHeap = signal.heapEvidence != null,
        copy = LSPosedRowCopy(
            label = signal.copy?.label?.toUiText() ?: lsposedLiteral(signal.label),
            value = signal.copy?.value?.toUiText() ?: lsposedLiteral(signal.value),
            detail = signal.copy?.detail?.toUiText() ?: lsposedLiteral(signal.detail),
        ),
    )
}

private fun signalStatus(signal: LSPosedSignal): DetectorStatus {
    return when (signal.severity) {
        LSPosedSignalSeverity.DANGER -> DetectorStatus.danger()
        LSPosedSignalSeverity.WARNING -> DetectorStatus.warning()
    }
}

private fun LSPosedReport.sectionUnavailable(group: LSPosedSignalGroup): Boolean {
    return when (group) {
        LSPosedSignalGroup.NATIVE -> !nativeAvailable || !nativeMapsAvailable || !nativeHeapAvailable
        LSPosedSignalGroup.PACKAGES -> packageVisibility != LSPosedPackageVisibility.FULL
        LSPosedSignalGroup.RUNTIME -> !runtimeArtifactAvailable || !logcatAvailable ||
            startupIo?.coverageLimited == true || !packageManagerObservation.hasCompleteCoverage
        LSPosedSignalGroup.POLICY -> !dirtyPolicyAvailable
        LSPosedSignalGroup.BINDER -> false
    }
}

internal fun buildMethodRows(report: LSPosedReport): List<LSPosedDetailRowModel> {
    return when (report.stage) {
        LSPosedStage.LOADING -> placeholderMethodRows(
            DetectorStatus.info(InfoKind.SUPPORT),
            "Pending",
            lsposedText(LSPosedCopyKey.VALUE_PENDING),
        )

        LSPosedStage.FAILED -> placeholderMethodRows(
            DetectorStatus.info(InfoKind.ERROR),
            "Error",
            lsposedText(LSPosedCopyKey.VALUE_ERROR),
        )

        LSPosedStage.READY -> report.methods.map { method ->
            LSPosedDetailRowModel(
                label = method.label,
                value = method.summary,
                status = methodStatus(method),
                detail = method.detail,
                detailMonospace = false,
                icon = method.method.rowIcon(),
                canExportHeap = method.method == LSPosedMethod.NATIVE_HEAP,
                copy = LSPosedRowCopy(
                    label = method.copy?.label?.toUiText() ?: method.method.copyLabel(),
                    value = method.copy?.summary?.toUiText() ?: lsposedLiteral(method.summary),
                    detail = method.copy?.detail?.toUiText() ?: lsposedLiteral(method.detail),
                ),
            )
        }
    }
}

private fun placeholderMethodRows(
    status: DetectorStatus,
    value: String,
    valueCopy: UiText,
): List<LSPosedDetailRowModel> {
    return LSPosedMethod.entries.map { method ->
        LSPosedDetailRowModel(
            label = method.label,
            value = value,
            status = status,
            icon = method.rowIcon(),
            copy = LSPosedRowCopy(label = method.copyLabel(), value = valueCopy),
        )
    }
}

private fun LSPosedSignalGroup.rowLabelCopy(): UiText = lsposedText(
    when (this) {
        LSPosedSignalGroup.RUNTIME -> LSPosedCopyKey.ROW_RUNTIME_PROBES
        LSPosedSignalGroup.BINDER -> LSPosedCopyKey.ROW_BINDER_PROBES
        LSPosedSignalGroup.PACKAGES -> LSPosedCopyKey.ROW_PACKAGES
        LSPosedSignalGroup.POLICY -> LSPosedCopyKey.ROW_POLICY
        LSPosedSignalGroup.NATIVE -> LSPosedCopyKey.ROW_NATIVE
    },
)

private fun LSPosedProbe.rowIcon(): LSPosedRowIcon? = when (this) {
    LSPosedProbe.BINDER,
    LSPosedProbe.BRIDGE_FIELD -> LSPosedRowIcon.BRIDGE
    LSPosedProbe.PACKAGE,
    LSPosedProbe.PACKAGE_MANAGER -> LSPosedRowIcon.PACKAGE
    LSPosedProbe.NATIVE_TRACE,
    LSPosedProbe.ART_CLASSLOADER -> LSPosedRowIcon.MEMORY
    LSPosedProbe.DIRTY_POLICY -> LSPosedRowIcon.POLICY
    LSPosedProbe.CLASS,
    LSPosedProbe.STACK -> LSPosedRowIcon.HOOK
    LSPosedProbe.CLASS_LOADER,
    LSPosedProbe.HOOK_CALLBACK,
    LSPosedProbe.ZYGOTE_PERMISSION,
    LSPosedProbe.RUNTIME_ARTIFACT,
    LSPosedProbe.STARTUP_IO,
    LSPosedProbe.LOGCAT -> null
}

private fun LSPosedSignalGroup.fallbackIcon(): LSPosedRowIcon? = when (this) {
    LSPosedSignalGroup.PACKAGES -> LSPosedRowIcon.PACKAGE
    LSPosedSignalGroup.POLICY -> LSPosedRowIcon.POLICY
    LSPosedSignalGroup.NATIVE,
    LSPosedSignalGroup.RUNTIME,
    LSPosedSignalGroup.BINDER -> null
}

private fun LSPosedMethod.rowIcon(): LSPosedRowIcon? = when (this) {
    LSPosedMethod.XPOSED_BRIDGE_FIELDS,
    LSPosedMethod.BINDER_BRIDGE -> LSPosedRowIcon.BRIDGE
    LSPosedMethod.PACKAGE_CATALOG,
    LSPosedMethod.PACKAGE_MANAGER_PROBE -> LSPosedRowIcon.PACKAGE
    LSPosedMethod.NATIVE_HEAP,
    LSPosedMethod.ART_CLASSLOADERS -> LSPosedRowIcon.MEMORY
    LSPosedMethod.DIRTY_SEPOLICY -> LSPosedRowIcon.POLICY
    LSPosedMethod.XPOSED_META_DATA,
    LSPosedMethod.STACK_TRACE -> LSPosedRowIcon.HOOK
    else -> null
}

private fun methodStatus(method: LSPosedMethodResult): DetectorStatus {
    return when (method.outcome) {
        LSPosedMethodOutcome.INFO -> DetectorStatus(DetectionSeverity.INFO)
        LSPosedMethodOutcome.CLEAN -> DetectorStatus.allClear()
        LSPosedMethodOutcome.WARNING -> DetectorStatus.warning()
        LSPosedMethodOutcome.DETECTED -> DetectorStatus.danger()
        LSPosedMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
    }
}
