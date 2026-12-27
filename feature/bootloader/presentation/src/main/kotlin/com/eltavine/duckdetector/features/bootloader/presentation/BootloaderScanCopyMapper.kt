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

package com.eltavine.duckdetector.features.bootloader.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingGroup
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderReport
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderStage
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderDetailRowCopy

/** Maps the Bootloader scan summary rows to localized copy descriptors. */

internal fun buildCopyScanRows(report: BootloaderReport): List<BootloaderDetailRowCopy> {
    val labels = scanPlaceholderLabels()
    return when (report.stage) {
        BootloaderStage.LOADING -> placeholderRows(
            labels,
            UiText.Message(BootloaderCopyKey.VALUE_PENDING),
            DetectorStatus.info(InfoKind.SUPPORT),
        )

        BootloaderStage.FAILED -> placeholderRows(
            labels,
            UiText.Message(BootloaderCopyKey.VALUE_ERROR),
            DetectorStatus.info(InfoKind.ERROR),
        )

        BootloaderStage.READY -> listOf(
            scanRow(
                BootloaderCopyKey.ROW_PROPERTIES_CHECKED,
                report.checkedPropertyCount,
                DetectorStatus.info(InfoKind.SUPPORT),
            ),
            scanRow(
                BootloaderCopyKey.ROW_PROPERTIES_OBSERVED,
                report.observedPropertyCount,
                if (report.observedPropertyCount > 0) DetectorStatus.allClear()
                else DetectorStatus.info(InfoKind.SUPPORT),
            ),
            scanRow(
                BootloaderCopyKey.ROW_NATIVE_HITS,
                report.nativePropertyHitCount,
                if (report.nativePropertyHitCount > 0) DetectorStatus.allClear()
                else DetectorStatus.info(InfoKind.SUPPORT),
            ),
            scanRow(
                BootloaderCopyKey.ROW_RAW_BOOT_HITS,
                report.rawBootParamHitCount,
                if (report.rawBootParamHitCount > 0) DetectorStatus.allClear()
                else DetectorStatus.info(InfoKind.SUPPORT),
            ),
            scanRow(
                BootloaderCopyKey.ROW_SOURCE_MISMATCHES,
                report.sourceMismatchCount,
                if (report.sourceMismatchCount > 0) DetectorStatus.warning()
                else DetectorStatus.allClear(),
            ),
            scanRow(
                BootloaderCopyKey.ROW_CROSS_CHECKS,
                report.consistencyFindingCount,
                when {
                    report.consistencyFindingCount == 0 -> DetectorStatus.allClear()
                    report.dangerFindings.any { it.group == BootloaderFindingGroup.CONSISTENCY } ->
                        DetectorStatus.danger()

                    else -> DetectorStatus.warning()
                },
            ),
            scanRow(
                BootloaderCopyKey.ROW_ATTESTATION_CHAIN,
                report.attestationChainLength,
                when {
                    report.attestationChainLength == 0 -> DetectorStatus.danger()
                    report.attestationAvailable -> DetectorStatus.allClear()
                    else -> DetectorStatus.info(InfoKind.SUPPORT)
                },
            ),
            BootloaderDetailRowCopy(
                label = UiText.Message(BootloaderCopyKey.ROW_HARDWARE_BACKED),
                value = UiText.Message(
                    if (report.hardwareBacked) BootloaderCopyKey.VALUE_YES
                    else BootloaderCopyKey.VALUE_NO,
                ),
                status = if (report.hardwareBacked) DetectorStatus.allClear()
                else DetectorStatus.info(InfoKind.SUPPORT),
            ),
        )
    }
}

internal fun scanRow(
    label: BootloaderCopyKey,
    count: Int,
    status: DetectorStatus,
): BootloaderDetailRowCopy {
    return BootloaderDetailRowCopy(
        label = UiText.Message(label),
        value = UiText.Literal(count.toString()),
        status = status,
    )
}

internal fun scanPlaceholderLabels(): List<UiText> = listOf(
    BootloaderCopyKey.ROW_PROPERTIES_CHECKED,
    BootloaderCopyKey.ROW_PROPERTIES_OBSERVED,
    BootloaderCopyKey.ROW_NATIVE_HITS,
    BootloaderCopyKey.ROW_RAW_BOOT_HITS,
    BootloaderCopyKey.ROW_SOURCE_MISMATCHES,
    BootloaderCopyKey.ROW_CROSS_CHECKS,
    BootloaderCopyKey.ROW_ATTESTATION_CHAIN,
    BootloaderCopyKey.ROW_HARDWARE_BACKED,
).map(UiText::Message)
