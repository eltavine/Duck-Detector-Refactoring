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

package com.eltavine.duckdetector.features.adbruntime.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeFinding
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeReport
import com.eltavine.duckdetector.features.adbruntime.domain.AdbRuntimeStage
import com.eltavine.duckdetector.features.adbruntime.domain.findings
import com.eltavine.duckdetector.features.adbruntime.domain.isAdbActive

internal object AdbRuntimeHeadlineCopyMapper {

    fun verdict(
        report: AdbRuntimeReport,
        findings: List<AdbRuntimeFinding> = report.findings(),
    ): UiText = when (report.stage) {
        AdbRuntimeStage.LOADING -> copyText(AdbRuntimeCopyKey.VERDICT_SCANNING)
        AdbRuntimeStage.FAILED -> copyText(AdbRuntimeCopyKey.VERDICT_SCAN_FAILED)
        AdbRuntimeStage.READY -> when {
            findings.isNotEmpty() -> copyPlural(
                AdbRuntimeCopyKey.VERDICT_CONTRADICTIONS,
                findings.size.toLong(),
                TextArg.Count(findings.size.toLong()),
            )
            report.isAdbActive() -> copyText(AdbRuntimeCopyKey.VERDICT_ADB_ENABLED)
            !report.probed -> copyText(AdbRuntimeCopyKey.VERDICT_NOT_EVALUATED)
            else -> copyText(AdbRuntimeCopyKey.VERDICT_CONSISTENT)
        }
    }

    fun summary(
        report: AdbRuntimeReport,
        findings: List<AdbRuntimeFinding> = report.findings(),
    ): UiText = when (report.stage) {
        AdbRuntimeStage.LOADING -> copyText(AdbRuntimeCopyKey.SUMMARY_LOADING)
        AdbRuntimeStage.FAILED -> report.errorMessage?.let(UiText::Literal)
            ?: copyText(AdbRuntimeCopyKey.SUMMARY_FAILED)
        AdbRuntimeStage.READY -> when {
            findings.isNotEmpty() -> copyText(AdbRuntimeCopyKey.SUMMARY_FINDINGS)
            report.isAdbActive() -> copyText(AdbRuntimeCopyKey.SUMMARY_ACTIVE)
            !report.probed -> unavailableDetailText(report.unavailableNote, report.unavailableReason)
                ?: copyText(AdbRuntimeCopyKey.SUMMARY_UNPROBED)
            else -> copyText(AdbRuntimeCopyKey.SUMMARY_CLEAN)
        }
    }
}
