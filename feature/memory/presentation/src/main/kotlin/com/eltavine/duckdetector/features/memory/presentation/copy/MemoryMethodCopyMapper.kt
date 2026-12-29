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

package com.eltavine.duckdetector.features.memory.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage

internal object MemoryMethodCopyMapper {

    fun mapRows(report: MemoryReport): List<MemoryRowCopy> = when (report.stage) {
        MemoryStage.LOADING -> placeholderMethodRows(
            status = DetectorStatus.info(InfoKind.SUPPORT),
            value = copyText(MemoryCopyKey.VALUE_PENDING),
        )
        MemoryStage.FAILED -> placeholderMethodRows(
            status = DetectorStatus.info(InfoKind.ERROR),
            value = copyText(MemoryCopyKey.VALUE_ERROR),
        )
        MemoryStage.READY -> report.methods.map { method ->
            MemoryRowCopy(
                label = copyText(method.method.copyKey()),
                value = method.summaryCopy?.toUiText() ?: literalText(method.summary),
                status = method.outcome.status(),
                detail = method.detailText?.toCopyText()
                    ?: method.detailCopy?.let { copyText(it.copyKey()) }
                    ?: literalText(method.detail),
                icon = method.method.rowIcon(),
            )
        }
    }

    fun mapScanRows(report: MemoryReport): List<MemoryRowCopy> = when (report.stage) {
        MemoryStage.LOADING -> placeholderScanRows(
            DetectorStatus.info(InfoKind.SUPPORT),
            copyText(MemoryCopyKey.VALUE_PENDING),
        )
        MemoryStage.FAILED -> placeholderScanRows(
            DetectorStatus.info(InfoKind.ERROR),
            copyText(MemoryCopyKey.VALUE_ERROR),
        )
        MemoryStage.READY -> readyScanRows(report)
    }

    private fun placeholderMethodRows(
        status: DetectorStatus,
        value: UiText,
    ): List<MemoryRowCopy> = MemoryMethod.entries.map { method ->
        MemoryRowCopy(
            label = copyText(method.copyKey()),
            value = value,
            status = status,
            icon = method.rowIcon(),
        )
    }

    private fun placeholderScanRows(
        status: DetectorStatus,
        value: UiText,
    ): List<MemoryRowCopy> = scanRowKeys().map { key ->
        MemoryRowCopy(label = copyText(key), value = value, status = status)
    }

    private fun scanRowKeys(): List<MemoryCopyKey> = listOf(
        MemoryCopyKey.SCAN_DANGER_FINDINGS,
        MemoryCopyKey.SCAN_REVIEW_FINDINGS,
        MemoryCopyKey.SCAN_MODIFIED_FUNCTIONS,
        MemoryCopyKey.SCAN_ELF_TEXT_SEGMENTS,
        MemoryCopyKey.METHOD_CROSS_SEGMENT_JUMPS,
        MemoryCopyKey.SCAN_NATIVE_LIBRARY,
    )

    private fun readyScanRows(report: MemoryReport): List<MemoryRowCopy> {
        val dangerStatus = when {
            report.dangerFindingCount > 0 -> DetectorStatus.danger()
            report.nativeAvailable -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        }
        val reviewStatus = when {
            report.reviewFindingCount > 0 -> DetectorStatus.warning()
            report.nativeAvailable -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        }
        val modifiedStatus = when {
            report.modifiedFunctionCount > 0 -> DetectorStatus.warning()
            report.nativeAvailable -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        }
        val elfStatus = when {
            report.externalViewModified || report.elfTextModified -> DetectorStatus.danger()
            !report.nativeAvailable || report.elfTextCheckedCount == 0 ||
                report.elfTextUnverifiedCount > 0 -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
        val jumpHit = report.crossSegmentJump || report.crossSegmentJumpCount > 0
        val jumpStatus = when {
            jumpHit -> DetectorStatus.danger()
            !report.nativeAvailable || !report.jumpScanSupported || !report.jumpScanAvailable ->
                DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
        return listOf(
            MemoryRowCopy(
                label = copyText(MemoryCopyKey.SCAN_DANGER_FINDINGS),
                value = if (report.nativeAvailable || report.dangerFindingCount > 0) {
                    countText(report.dangerFindingCount)
                } else {
                    notAvailable()
                },
                status = dangerStatus,
            ),
            MemoryRowCopy(
                label = copyText(MemoryCopyKey.SCAN_REVIEW_FINDINGS),
                value = if (report.nativeAvailable || report.reviewFindingCount > 0) {
                    countText(report.reviewFindingCount)
                } else {
                    notAvailable()
                },
                status = reviewStatus,
            ),
            MemoryRowCopy(
                label = copyText(MemoryCopyKey.SCAN_MODIFIED_FUNCTIONS),
                value = if (report.nativeAvailable || report.modifiedFunctionCount > 0) {
                    countText(report.modifiedFunctionCount)
                } else {
                    notAvailable()
                },
                status = modifiedStatus,
            ),
            MemoryRowCopy(
                label = copyText(MemoryCopyKey.SCAN_ELF_TEXT_SEGMENTS),
                value = elfSegmentValue(report),
                status = elfStatus,
            ),
            MemoryRowCopy(
                label = copyText(MemoryCopyKey.METHOD_CROSS_SEGMENT_JUMPS),
                value = when {
                    jumpHit -> countText(report.crossSegmentJumpCount)
                    !report.nativeAvailable -> notAvailable()
                    !report.jumpScanSupported -> copyText(MemoryCopyKey.SUMMARY_VALUE_UNSUPPORTED_ABI)
                    !report.jumpScanAvailable -> copyText(MemoryCopyKey.VALUE_UNAVAILABLE)
                    else -> countText(report.crossSegmentJumpCount)
                },
                status = jumpStatus,
            ),
            MemoryRowCopy(
                label = copyText(MemoryCopyKey.SCAN_NATIVE_LIBRARY),
                value = if (report.nativeAvailable) {
                    copyText(MemoryCopyKey.VALUE_LOADED)
                } else {
                    copyText(MemoryCopyKey.VALUE_UNAVAILABLE)
                },
                status = if (report.nativeAvailable) {
                    DetectorStatus.allClear()
                } else {
                    DetectorStatus.info(InfoKind.ERROR)
                },
            ),
        )
    }

    private fun elfSegmentValue(report: MemoryReport): UiText = when {
        !report.nativeAvailable -> notAvailable()
        report.elfTextCheckedCount == 0 -> countText(0)
        report.elfTextUnverifiedCount > 0 -> copyText(
            MemoryCopyKey.SCAN_ELF_TEXT_UNVERIFIED,
            countArg(report.elfTextCheckedCount),
            countArg(report.elfTextUnverifiedCount),
        )
        report.externalViewAvailable -> copyText(
            MemoryCopyKey.SCAN_ELF_TEXT_PROCESS_VM,
            countArg(report.elfTextCheckedCount),
        )
        else -> copyText(
            MemoryCopyKey.SCAN_ELF_TEXT_IN_PROC,
            countArg(report.elfTextCheckedCount),
        )
    }

    private fun notAvailable() = copyText(MemoryCopyKey.VALUE_NOT_AVAILABLE)
}
