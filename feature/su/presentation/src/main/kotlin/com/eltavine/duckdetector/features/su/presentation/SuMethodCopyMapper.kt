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
import com.eltavine.duckdetector.features.su.domain.SuMethodDetail
import com.eltavine.duckdetector.features.su.domain.SuMethodKind
import com.eltavine.duckdetector.features.su.domain.SuMethodOutcome
import com.eltavine.duckdetector.features.su.domain.SuMethodResult
import com.eltavine.duckdetector.features.su.domain.SuMethodSummaryKind
import com.eltavine.duckdetector.features.su.domain.SuReport
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import com.eltavine.duckdetector.features.su.presentation.model.SuDetailRowCopy

internal fun buildMethodRowsCopy(report: SuReport): List<SuDetailRowCopy> = when (report.stage) {
    SuStage.LOADING -> placeholderMethodRows(
        value = UiText.Message(SuCopyKey.VALUE_PENDING),
        status = DetectorStatus.info(InfoKind.SUPPORT),
    )
    SuStage.FAILED -> placeholderMethodRows(
        value = UiText.Message(SuCopyKey.VALUE_FAILED),
        status = DetectorStatus.info(InfoKind.ERROR),
    )
    SuStage.READY -> report.methods.map { result ->
        SuDetailRowCopy(
            label = methodLabelCopy(result),
            value = methodSummaryCopy(result),
            status = methodStatus(result.outcome),
            detail = methodDetailCopy(result),
            detailMonospace = true,
        )
    }
}

internal fun buildScanRowsCopy(report: SuReport): List<SuDetailRowCopy> = when (report.stage) {
    SuStage.LOADING -> listOf(
        scanRow(SuCopyKey.SCAN_SU_PATHS_CHECKED, UiText.Message(SuCopyKey.VALUE_PENDING), DetectorStatus.info(InfoKind.SUPPORT)),
        scanRow(SuCopyKey.SCAN_DAEMON_PATHS_CHECKED, UiText.Message(SuCopyKey.VALUE_PENDING), DetectorStatus.info(InfoKind.SUPPORT)),
        scanRow(SuCopyKey.SCAN_PROC_CONTEXTS_CHECKED, UiText.Message(SuCopyKey.VALUE_PENDING), DetectorStatus.info(InfoKind.SUPPORT)),
        scanRow(SuCopyKey.SCAN_PROC_READS_DENIED, UiText.Message(SuCopyKey.VALUE_PENDING), DetectorStatus.info(InfoKind.SUPPORT)),
    )
    SuStage.FAILED -> listOf(
        scanRow(SuCopyKey.SCAN_SU_PATHS_CHECKED, UiText.Message(SuCopyKey.VALUE_ERROR), DetectorStatus.info(InfoKind.ERROR)),
        scanRow(SuCopyKey.SCAN_DAEMON_PATHS_CHECKED, UiText.Message(SuCopyKey.VALUE_ERROR), DetectorStatus.info(InfoKind.ERROR)),
        scanRow(SuCopyKey.SCAN_PROC_CONTEXTS_CHECKED, UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE), DetectorStatus.info(InfoKind.SUPPORT)),
        scanRow(SuCopyKey.SCAN_PROC_READS_DENIED, UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE), DetectorStatus.info(InfoKind.SUPPORT)),
    )
    SuStage.READY -> listOf(
        scanRow(
            SuCopyKey.SCAN_SU_PATHS_CHECKED,
            UiText.Literal(report.checkedSuPathCount.toString()),
            DetectorStatus.info(InfoKind.SUPPORT),
        ),
        scanRow(
            SuCopyKey.SCAN_DAEMON_PATHS_CHECKED,
            UiText.Literal(report.checkedDaemonPathCount.toString()),
            DetectorStatus.info(InfoKind.SUPPORT),
        ),
        scanRow(
            SuCopyKey.SCAN_PROC_CONTEXTS_CHECKED,
            if (report.nativeAvailable) {
                UiText.Literal(report.checkedProcessCount.toString())
            } else {
                UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE)
            },
            if (report.nativeAvailable && report.checkedProcessCount > 0) {
                DetectorStatus.allClear()
            } else {
                DetectorStatus.info(InfoKind.SUPPORT)
            },
        ),
        scanRow(
            SuCopyKey.SCAN_PROC_READS_DENIED,
            if (report.nativeAvailable) {
                UiText.Literal(report.deniedProcessCount.toString())
            } else {
                UiText.Message(SuCopyKey.VALUE_NOT_AVAILABLE)
            },
            DetectorStatus.info(InfoKind.SUPPORT),
        ),
    )
}

private fun placeholderMethodRows(value: UiText, status: DetectorStatus): List<SuDetailRowCopy> = listOf(
    SuMethodKind.DAEMON_SCAN,
    SuMethodKind.FILE_SCAN,
    SuMethodKind.NATIVE_SYSCALL,
    SuMethodKind.NATIVE_LIBRARY,
).map { kind -> SuDetailRowCopy(label = UiText.Message(kind.labelKey()), value = value, status = status) }

private fun scanRow(label: SuCopyKey, value: UiText, status: DetectorStatus): SuDetailRowCopy =
    SuDetailRowCopy(label = UiText.Message(label), value = value, status = status)

private fun methodLabelCopy(result: SuMethodResult): UiText = when (result.kind) {
    SuMethodKind.UNKNOWN -> UiText.Literal(result.label)
    else -> UiText.Message(result.kind.labelKey())
}

private fun methodSummaryCopy(result: SuMethodResult): UiText = when (result.summaryKind) {
    SuMethodSummaryKind.DAEMON_NAMES,
    SuMethodSummaryKind.UNKNOWN -> UiText.Literal(result.summary)
    SuMethodSummaryKind.CLEAN -> UiText.Message(SuCopyKey.METHOD_SUMMARY_CLEAN)
    SuMethodSummaryKind.PARTIAL -> UiText.Message(SuCopyKey.METHOD_SUMMARY_PARTIAL)
    SuMethodSummaryKind.SU_FOUND -> UiText.Message(SuCopyKey.METHOD_SUMMARY_SU_FOUND)
    SuMethodSummaryKind.ROOT_CONTEXT -> UiText.Message(SuCopyKey.METHOD_SUMMARY_ROOT_CONTEXT)
    SuMethodSummaryKind.FALLBACK_ABNORMAL -> UiText.Message(SuCopyKey.METHOD_SUMMARY_FALLBACK_ABNORMAL)
    SuMethodSummaryKind.FALLBACK_CONTEXT -> UiText.Message(SuCopyKey.METHOD_SUMMARY_FALLBACK_CONTEXT)
    SuMethodSummaryKind.UNAVAILABLE -> UiText.Message(SuCopyKey.METHOD_SUMMARY_UNAVAILABLE)
    SuMethodSummaryKind.NORMAL -> UiText.Message(SuCopyKey.METHOD_SUMMARY_NORMAL)
    SuMethodSummaryKind.LOADED -> UiText.Message(SuCopyKey.METHOD_SUMMARY_LOADED)
}

private fun methodStatus(outcome: SuMethodOutcome): DetectorStatus = when (outcome) {
    SuMethodOutcome.CLEAN -> DetectorStatus.allClear()
    SuMethodOutcome.DETECTED -> DetectorStatus.danger()
    SuMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
}

private fun methodDetailCopy(result: SuMethodResult): UiText? = when (val facts = result.detailFacts) {
    is SuMethodDetail.RawLines -> result.detail?.let(UiText::Literal)
        ?: facts.lines.takeIf { it.isNotEmpty() }?.joinToString(", ")?.let(UiText::Literal)
    is SuMethodDetail.UnobservedPaths -> UiText.Plural(
        key = SuCopyKey.METHOD_DETAIL_UNOBSERVED_PATHS,
        count = facts.totalCount.toLong(),
        args = listOf(
            TextArg.Count(facts.unobservableCount.toLong()),
            TextArg.Count(facts.totalCount.toLong()),
        ),
    )
    is SuMethodDetail.Native -> nativeDetailCopy(facts) ?: result.detail?.let(UiText::Literal)
    SuMethodDetail.None -> result.detail?.let(UiText::Literal)
}

private fun nativeDetailCopy(facts: SuMethodDetail.Native): UiText? {
    val self = facts.selfContext?.takeIf { it.isNotBlank() }
    val processes = facts.suspiciousProcesses.joinToString("\n").ifBlank { null }
    val checked = TextArg.Count(facts.checkedProcessCount.toLong())
    val denied = TextArg.Count(facts.deniedProcessCount.toLong())
    return when {
        self != null && facts.nativeAvailable && processes != null -> UiText.Message(
            key = SuCopyKey.METHOD_DETAIL_SELF_CHECKS_AND_PROCESSES,
            args = listOf(TextArg.Literal(self), checked, denied, TextArg.Literal(processes)),
        )
        self != null && facts.nativeAvailable -> UiText.Message(
            key = SuCopyKey.METHOD_DETAIL_SELF_AND_CHECKS,
            args = listOf(TextArg.Literal(self), checked, denied),
        )
        self != null && processes != null -> UiText.Message(
            key = SuCopyKey.METHOD_DETAIL_SELF_WITH_PROCESSES,
            args = listOf(TextArg.Literal(self), TextArg.Literal(processes)),
        )
        self != null -> UiText.Message(SuCopyKey.METHOD_DETAIL_SELF, listOf(TextArg.Literal(self)))
        facts.nativeAvailable && processes != null -> UiText.Message(
            key = SuCopyKey.METHOD_DETAIL_CHECKS_WITH_PROCESSES,
            args = listOf(checked, denied, TextArg.Literal(processes)),
        )
        facts.nativeAvailable -> UiText.Message(SuCopyKey.METHOD_DETAIL_CHECKS, listOf(checked, denied))
        processes != null -> UiText.Literal(processes)
        else -> null
    }
}

private fun SuMethodKind.labelKey(): SuCopyKey = when (this) {
    SuMethodKind.DAEMON_SCAN -> SuCopyKey.METHOD_LABEL_DAEMON_SCAN
    SuMethodKind.FILE_SCAN -> SuCopyKey.METHOD_LABEL_FILE_SCAN
    SuMethodKind.NATIVE_SYSCALL -> SuCopyKey.METHOD_LABEL_NATIVE_SYSCALL
    SuMethodKind.NATIVE_LIBRARY -> SuCopyKey.METHOD_LABEL_NATIVE_LIBRARY
    SuMethodKind.UNKNOWN -> error("Unknown method kinds use raw labels")
}
