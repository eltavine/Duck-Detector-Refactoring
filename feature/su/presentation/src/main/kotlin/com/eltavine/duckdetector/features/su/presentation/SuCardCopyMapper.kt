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
import com.eltavine.duckdetector.features.su.domain.SuReport
import com.eltavine.duckdetector.features.su.domain.SuFailureKind
import com.eltavine.duckdetector.features.su.domain.SuStage
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import com.eltavine.duckdetector.features.su.presentation.model.SuCardCopy

/** Builds the complete localizable copy for one SU report without consulting Android resources. */
internal class SuCardCopyMapper {

    fun map(report: SuReport): SuCardCopy = SuCardCopy(
        title = UiText.Message(SuCopyKey.TITLE),
        subtitle = buildSubtitle(report),
        verdict = buildVerdict(report),
        summary = buildSummary(report),
        headerFacts = buildHeaderFactsCopy(report),
        artifactRows = buildArtifactRowsCopy(report),
        contextRows = buildContextRowsCopy(report),
        impactItems = buildImpactItemsCopy(report),
        methodRows = buildMethodRowsCopy(report),
        scanRows = buildScanRowsCopy(report),
    )

    private fun buildSubtitle(report: SuReport): UiText = when (report.stage) {
        SuStage.LOADING -> UiText.Message(SuCopyKey.SUBTITLE_LOADING)
        SuStage.FAILED -> UiText.Message(SuCopyKey.SUBTITLE_FAILED)
        SuStage.READY -> UiText.Message(
            key = if (report.nativeAvailable) {
                SuCopyKey.SUBTITLE_READY_NATIVE
            } else {
                SuCopyKey.SUBTITLE_READY_FALLBACK
            },
            args = listOf(
                TextArg.Count(report.checkedSuPathCount.toLong()),
                TextArg.Count(report.checkedDaemonPathCount.toLong()),
            ),
        )
    }

    private fun buildVerdict(report: SuReport): UiText = when (report.stage) {
        SuStage.LOADING -> UiText.Message(SuCopyKey.VERDICT_LOADING)
        SuStage.FAILED -> UiText.Message(SuCopyKey.VERDICT_FAILED)
        SuStage.READY -> when {
            report.daemons.isNotEmpty() -> UiText.Message(
                key = SuCopyKey.VERDICT_DAEMON_DETECTED,
                args = listOf(TextArg.Nested(daemonNamesText(report))),
            )
            report.selfContextAbnormal || report.suspiciousProcesses.isNotEmpty() ->
                UiText.Message(SuCopyKey.VERDICT_ABNORMAL_CONTEXT)
            report.suBinaries.isNotEmpty() -> UiText.Message(SuCopyKey.VERDICT_SU_BINARY_DETECTED)
            !report.nativeAvailable -> UiText.Message(SuCopyKey.VERDICT_NO_INDICATORS_LIMITED)
            else -> UiText.Message(SuCopyKey.VERDICT_NO_INDICATORS)
        }
    }

    private fun buildSummary(report: SuReport): UiText = when (report.stage) {
        SuStage.LOADING -> UiText.Message(SuCopyKey.SUMMARY_LOADING)
        SuStage.FAILED -> failureCopy(report, SuCopyKey.SUMMARY_FAILED)
        SuStage.READY -> when {
            report.daemons.isNotEmpty() -> UiText.Message(
                key = SuCopyKey.SUMMARY_DAEMON_FOOTPRINTS,
                args = listOf(TextArg.Nested(daemonNamesText(report))),
            )
            report.selfContextAbnormal || report.suspiciousProcesses.isNotEmpty() ->
                UiText.Message(SuCopyKey.SUMMARY_ABNORMAL_CONTEXT)
            report.suBinaries.isNotEmpty() -> UiText.Message(SuCopyKey.SUMMARY_SU_BINARIES)
            !report.nativeAvailable -> UiText.Message(SuCopyKey.SUMMARY_PROC_UNAVAILABLE)
            else -> UiText.Message(SuCopyKey.SUMMARY_CLEAN)
        }
    }
}

/**
 * Only the repository's typed fixed fallback is localizable. A raw exception message remains literal
 * technical evidence even when its text happens to match a catalog string.
 */
internal fun failureDetailCopy(report: SuReport): UiText? = when {
    report.failureKind == SuFailureKind.SCAN_FAILED -> UiText.Message(SuCopyKey.ERROR_SCAN_FAILED)
    else -> report.errorMessage?.let(UiText::Literal)
}

internal fun failureCopy(report: SuReport, fallbackKey: SuCopyKey): UiText =
    failureDetailCopy(report) ?: UiText.Message(fallbackKey)
