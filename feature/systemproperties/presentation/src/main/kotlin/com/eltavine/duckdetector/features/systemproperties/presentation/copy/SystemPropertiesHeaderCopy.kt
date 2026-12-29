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

package com.eltavine.duckdetector.features.systemproperties.presentation.copy

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySignal
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesReport
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesStage
import com.eltavine.duckdetector.features.systemproperties.domain.hasReducedCoverage
import com.eltavine.duckdetector.features.systemproperties.presentation.model.SystemPropertiesHeaderFact
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyText as Text

internal data class SystemPropertiesHeaderCopy(
    val subtitle: UiText,
    val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<SystemPropertiesFactCopy>,
)

internal fun buildHeaderCopy(
    report: SystemPropertiesReport,
): SystemPropertiesHeaderCopy = SystemPropertiesHeaderCopy(
    subtitle = buildSubtitleCopy(report),
    verdict = buildVerdictCopy(report),
    summary = buildSummaryCopy(report),
    headerFacts = buildHeaderFactsCopy(report),
)

private fun buildHeaderFactsCopy(report: SystemPropertiesReport): List<SystemPropertiesFactCopy> {
    if (report.stage != SystemPropertiesStage.READY) {
        val value = if (report.stage == SystemPropertiesStage.FAILED) Key.VALUE_ERROR else Key.VALUE_PENDING
        val status = if (report.stage == SystemPropertiesStage.FAILED) {
            DetectorStatus.info(InfoKind.ERROR)
        } else {
            DetectorStatus.info(InfoKind.SUPPORT)
        }
        return SystemPropertiesHeaderFact.entries.map { fact ->
            SystemPropertiesFactCopy(Text.message(factLabelKey(fact)), Text.message(value), status)
        }
    }
    val bootSignals = report.signals.filter {
        it.category == SystemPropertyCategory.VERIFIED_BOOT || it.category == SystemPropertyCategory.PARTITION_VERITY
    }
    val buildSignals = report.signals.filter { it.category == SystemPropertyCategory.BUILD_PROFILE }
    return listOf(
        SystemPropertiesFactCopy(
            Text.message(Key.FACT_CRITICAL),
            countOrNone(report.dangerSignals.size),
            if (report.dangerSignals.isEmpty()) DetectorStatus.allClear() else DetectorStatus.danger(),
        ),
        SystemPropertiesFactCopy(
            Text.message(Key.FACT_REVIEW),
            countOrNone(report.warningSignals.size),
            if (report.warningSignals.isEmpty()) DetectorStatus.allClear() else DetectorStatus.warning(),
        ),
        SystemPropertiesFactCopy(
            Text.message(Key.FACT_BOOT),
            countOrClean(report.bootSignalCount),
            categoryStatus(bootSignals),
        ),
        SystemPropertiesFactCopy(
            Text.message(Key.FACT_BUILD),
            countOrClean(report.buildProfileSignalCount),
            categoryStatus(buildSignals),
        ),
    )
}

private fun categoryStatus(signals: List<SystemPropertySignal>): DetectorStatus = when {
    signals.any { it.severity == SystemPropertySeverity.DANGER } -> DetectorStatus.danger()
    signals.any { it.severity == SystemPropertySeverity.WARNING } -> DetectorStatus.warning()
    signals.any { it.severity == SystemPropertySeverity.SAFE } -> DetectorStatus.allClear()
    else -> DetectorStatus.info(InfoKind.SUPPORT)
}

private fun buildSubtitleCopy(report: SystemPropertiesReport): UiText = when (report.stage) {
    SystemPropertiesStage.LOADING -> Text.message(Key.SUBTITLE_LOADING)
    SystemPropertiesStage.FAILED -> Text.message(Key.SUBTITLE_FAILED)
    SystemPropertiesStage.READY -> {
        val base = Text.message(
            Key.SUBTITLE_READY,
            Text.count(report.checkedRuleCount),
            Text.count(report.infoPropertyCount),
            Text.count(report.nativeHitCount),
            Text.count(report.buildSignalCount),
        )
        if (report.propAreaHoleCount > 0) {
            val holes = Text.plural(
                Key.SUBTITLE_HOLES,
                report.propAreaHoleCount,
                Text.count(report.propAreaHoleCount),
            )
            Text.inline(base, holes)
        } else {
            base
        }
    }
}

private fun buildVerdictCopy(report: SystemPropertiesReport): UiText = when (report.stage) {
    SystemPropertiesStage.LOADING -> Text.message(Key.VERDICT_LOADING)
    SystemPropertiesStage.FAILED -> Text.message(Key.VERDICT_FAILED)
    SystemPropertiesStage.READY -> when {
        report.hasDangerSignals -> Text.plural(
            Key.VERDICT_DANGER,
            report.dangerSignals.size,
            Text.count(report.dangerSignals.size),
        )
        report.hasWarningSignals -> Text.plural(
            Key.VERDICT_WARNING,
            report.warningSignals.size,
            Text.count(report.warningSignals.size),
        )
        report.hasReducedCoverage() -> Text.message(Key.VERDICT_REDUCED)
        else -> Text.message(Key.VERDICT_CLEAR)
    }
}

private fun buildSummaryCopy(report: SystemPropertiesReport): UiText = when (report.stage) {
    SystemPropertiesStage.LOADING -> Text.message(Key.SUMMARY_LOADING)
    SystemPropertiesStage.FAILED -> Text.failureText(
        report,
        noEvidence = Key.SUMMARY_NO_EVIDENCE,
        scanFailed = Key.SUMMARY_SCAN_FAILED,
        fallback = Key.SUMMARY_FAILED_FALLBACK,
    )
    SystemPropertiesStage.READY -> when {
        report.hasDangerSignals -> Text.message(Key.SUMMARY_DANGER)
        report.hasWarningSignals -> Text.message(Key.SUMMARY_WARNING)
        report.hasReducedCoverage() -> Text.message(Key.SUMMARY_REDUCED)
        else -> Text.message(Key.SUMMARY_CLEAR)
    }
}

private fun buildFactValue(report: SystemPropertiesReport, fact: SystemPropertiesHeaderFact): UiText =
    when (report.stage) {
        SystemPropertiesStage.LOADING -> Text.message(Key.VALUE_PENDING)
        SystemPropertiesStage.FAILED -> Text.message(Key.VALUE_ERROR)
        SystemPropertiesStage.READY -> when (fact) {
            SystemPropertiesHeaderFact.CRITICAL -> countOrNone(report.dangerSignals.size)
            SystemPropertiesHeaderFact.REVIEW -> countOrNone(report.warningSignals.size)
            SystemPropertiesHeaderFact.BOOT -> countOrClean(report.bootSignalCount)
            SystemPropertiesHeaderFact.BUILD -> countOrClean(report.buildProfileSignalCount)
        }
    }

private fun countOrNone(value: Int): UiText =
    if (value > 0) Text.number(value) else Text.message(Key.VALUE_NONE)

private fun countOrClean(value: Int): UiText =
    if (value > 0) Text.number(value) else Text.message(Key.VALUE_CLEAN)

private fun factLabelKey(fact: SystemPropertiesHeaderFact): Key = when (fact) {
    SystemPropertiesHeaderFact.CRITICAL -> Key.FACT_CRITICAL
    SystemPropertiesHeaderFact.REVIEW -> Key.FACT_REVIEW
    SystemPropertiesHeaderFact.BOOT -> Key.FACT_BOOT
    SystemPropertiesHeaderFact.BUILD -> Key.FACT_BUILD
}
