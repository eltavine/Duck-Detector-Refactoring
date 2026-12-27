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

package com.eltavine.duckdetector.features.customrom.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.CustomRomStage

/** Localizes the Framework traces section, whose probes are provided by native code. */
internal class CustomRomFrameworkCopyMapper {

    fun map(report: CustomRomReport): List<CustomRomRowCopy> = when (report.stage) {
        CustomRomStage.LOADING -> placeholderRows(
            status = DetectorStatus.info(InfoKind.SUPPORT),
            value = message(CustomRomCopyKey.VALUE_PENDING),
        )
        CustomRomStage.FAILED -> placeholderRows(
            status = DetectorStatus.info(InfoKind.ERROR),
            value = message(CustomRomCopyKey.VALUE_ERROR),
        )
        CustomRomStage.READY -> readyRows(report)
    }

    private fun readyRows(report: CustomRomReport): List<CustomRomRowCopy> {
        if (!report.nativeAvailable) {
            return FRAMEWORK_LABELS.map(::unavailableRow)
        }
        val rows = mutableListOf<CustomRomRowCopy>()
        rows.addAll(
            report.resourceInjectionFindings.takeIf { it.isNotEmpty() }?.map(::findingRow)
                ?: listOf(cleanRow(CustomRomCopyKey.LABEL_RESOURCE_MAPS)),
        )
        rows.addAll(
            report.platformFileFindings.takeIf { it.isNotEmpty() }?.map(::findingRow)
                ?: listOf(cleanRow(CustomRomCopyKey.LABEL_PLATFORM_FILES)),
        )
        rows.addAll(
            report.recoveryScripts.takeIf { it.isNotEmpty() }?.map(::recoveryScriptRow)
                ?: listOf(cleanRow(CustomRomCopyKey.LABEL_RECOVERY_SCRIPTS)),
        )
        rows.addAll(
            report.policyFindings.takeIf { it.isNotEmpty() }?.map(::findingRow)
                ?: listOf(cleanRow(CustomRomCopyKey.LABEL_SELINUX_POLICY)),
        )
        rows.addAll(
            when {
                report.symbolFindings.isNotEmpty() -> report.symbolFindings.map(::findingRow)
                report.symbolScanAvailable -> listOf(cleanRow(CustomRomCopyKey.LABEL_NATIVE_SYMBOLS))
                else -> listOf(
                    CustomRomRowCopy(
                        label = message(CustomRomCopyKey.LABEL_NATIVE_SYMBOLS),
                        value = message(CustomRomCopyKey.VALUE_UNSUPPORTED),
                        status = DetectorStatus.info(InfoKind.SUPPORT),
                        detail = listOf(message(CustomRomCopyKey.DETAIL_SYMBOLS_UNSUPPORTED)),
                    ),
                )
            },
        )
        rows.addAll(
            report.overlayFindings.takeIf { it.isNotEmpty() }?.map(::findingRow)
                ?: listOf(cleanRow(CustomRomCopyKey.LABEL_PRODUCT_OVERLAYS)),
        )
        return rows
    }

    private fun recoveryScriptRow(script: String): CustomRomRowCopy = CustomRomRowCopy(
        label = literal(script.substringAfterLast('/')),
        value = message(CustomRomCopyKey.VALUE_CUSTOM_ROM),
        status = DetectorStatus.warning(),
        detail = listOf(literal(script)),
        detailMonospace = true,
    )

    private fun findingRow(finding: CustomRomFinding): CustomRomRowCopy = CustomRomRowCopy(
        label = literal(finding.signal),
        value = literal(finding.romName),
        status = DetectorStatus.warning(),
        detail = listOf(literal(finding.detail)),
        detailMonospace = true,
    )

    private fun cleanRow(label: CustomRomCopyKey): CustomRomRowCopy = CustomRomRowCopy(
        label = message(label),
        value = message(CustomRomCopyKey.VALUE_CLEAN),
        status = DetectorStatus.allClear(),
    )

    private fun unavailableRow(label: CustomRomCopyKey): CustomRomRowCopy = CustomRomRowCopy(
        label = message(label),
        value = message(CustomRomCopyKey.VALUE_UNAVAILABLE),
        status = DetectorStatus.info(InfoKind.SUPPORT),
        detail = listOf(message(CustomRomCopyKey.DETAIL_NATIVE_FRAMEWORK_UNAVAILABLE)),
    )

    private fun placeholderRows(status: DetectorStatus, value: UiText): List<CustomRomRowCopy> =
        FRAMEWORK_LABELS.map { label -> CustomRomRowCopy(message(label), value, status) }

    private companion object {
        val FRAMEWORK_LABELS = listOf(
            CustomRomCopyKey.LABEL_RESOURCE_MAPS,
            CustomRomCopyKey.LABEL_PLATFORM_FILES,
            CustomRomCopyKey.LABEL_RECOVERY_SCRIPTS,
            CustomRomCopyKey.LABEL_SELINUX_POLICY,
            CustomRomCopyKey.LABEL_NATIVE_SYMBOLS,
            CustomRomCopyKey.LABEL_PRODUCT_OVERLAYS,
        )
    }
}
