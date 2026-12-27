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

package com.eltavine.duckdetector.features.su.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.su.domain.SuReport
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import com.eltavine.duckdetector.features.su.presentation.model.SuDetailRowCopy

internal fun buildArtifactRowsCopy(report: SuReport): List<SuDetailRowCopy> = when (report.stage) {
    SuStage.LOADING -> listOf(
        pendingRow(SuCopyKey.ROW_ROOT_DAEMONS),
        pendingRow(SuCopyKey.ROW_SU_BINARIES),
    )
    SuStage.FAILED -> listOf(
        failedRow(SuCopyKey.ROW_ROOT_DAEMONS, report.errorMessage),
        failedRow(SuCopyKey.ROW_SU_BINARIES, report.errorMessage),
    )
    SuStage.READY -> listOf(
        SuDetailRowCopy(
            label = UiText.Message(SuCopyKey.ROW_ROOT_DAEMONS),
            value = daemonNamesText(report),
            status = daemonStatus(report),
            detail = report.daemons
                .joinToString(separator = "\n") { finding -> "${finding.name}: ${finding.path}" }
                .ifBlank { null }
                ?.let(UiText::Literal),
            detailMonospace = true,
        ),
        SuDetailRowCopy(
            label = UiText.Message(SuCopyKey.ROW_SU_BINARIES),
            value = artifactCountText(report),
            status = artifactStatus(report),
            detail = report.suBinaries.joinToString(separator = "\n").ifBlank { null }?.let(UiText::Literal),
            detailMonospace = true,
        ),
    )
}

internal fun buildContextRowsCopy(report: SuReport): List<SuDetailRowCopy> = when (report.stage) {
    SuStage.LOADING -> listOf(
        pendingRow(SuCopyKey.ROW_SELF_CONTEXT),
        pendingRow(SuCopyKey.ROW_SUSPICIOUS_PROCESSES),
        SuDetailRowCopy(
            label = UiText.Message(SuCopyKey.ROW_PROBE_PATH),
            value = UiText.Message(SuCopyKey.VALUE_LOADING),
            status = DetectorStatus.info(InfoKind.SUPPORT),
        ),
    )
    SuStage.FAILED -> listOf(
        failedRow(SuCopyKey.ROW_SELF_CONTEXT, report.errorMessage),
        failedRow(SuCopyKey.ROW_SUSPICIOUS_PROCESSES, report.errorMessage),
        SuDetailRowCopy(
            label = UiText.Message(SuCopyKey.ROW_PROBE_PATH),
            value = UiText.Message(SuCopyKey.VALUE_UNAVAILABLE),
            status = DetectorStatus.info(InfoKind.ERROR),
            detail = report.errorMessage?.let(UiText::Literal),
        ),
    )
    SuStage.READY -> listOf(
        SuDetailRowCopy(
            label = UiText.Message(SuCopyKey.ROW_SELF_CONTEXT),
            value = contextValueText(report),
            status = contextStatus(report),
            detail = report.selfContext.takeIf { it.isNotBlank() }?.let(UiText::Literal)
                ?: UiText.Message(SuCopyKey.DETAIL_NO_SELF_CONTEXT),
            detailMonospace = report.selfContext.isNotBlank(),
        ),
        SuDetailRowCopy(
            label = UiText.Message(SuCopyKey.ROW_SUSPICIOUS_PROCESSES),
            value = suspiciousProcessesText(report),
            status = suspiciousProcessesStatus(report),
            detail = report.suspiciousProcesses.joinToString(separator = "\n").ifBlank { null }?.let(UiText::Literal)
                ?: UiText.Message(
                    if (report.nativeAvailable) {
                        SuCopyKey.DETAIL_NO_SUSPICIOUS_PROCESSES
                    } else {
                        SuCopyKey.DETAIL_NATIVE_UNAVAILABLE
                    },
                ),
            detailMonospace = true,
        ),
        SuDetailRowCopy(
            label = UiText.Message(SuCopyKey.ROW_PROBE_PATH),
            value = probePathText(report),
            status = probePathStatus(report),
            detail = if (report.nativeAvailable) {
                UiText.Message(
                    key = SuCopyKey.DETAIL_PROBE_NATIVE,
                    args = listOf(
                        TextArg.Count(report.checkedProcessCount.toLong()),
                        TextArg.Count(report.deniedProcessCount.toLong()),
                    ),
                )
            } else {
                UiText.Message(SuCopyKey.DETAIL_PROBE_FALLBACK)
            },
        ),
    )
}

private fun pendingRow(label: SuCopyKey): SuDetailRowCopy = SuDetailRowCopy(
    label = UiText.Message(label),
    value = UiText.Message(SuCopyKey.VALUE_PENDING),
    status = DetectorStatus.info(InfoKind.SUPPORT),
)

private fun failedRow(label: SuCopyKey, errorMessage: String?): SuDetailRowCopy = SuDetailRowCopy(
    label = UiText.Message(label),
    value = UiText.Message(SuCopyKey.VALUE_ERROR),
    status = DetectorStatus.info(InfoKind.ERROR),
    detail = errorMessage?.let(UiText::Literal),
)
