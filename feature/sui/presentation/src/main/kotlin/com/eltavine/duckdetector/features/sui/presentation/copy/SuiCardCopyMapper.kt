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

package com.eltavine.duckdetector.features.sui.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.sui.domain.SuiReport
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.SuiStage
import com.eltavine.duckdetector.features.sui.domain.toDetectorStatus
import com.eltavine.duckdetector.features.sui.presentation.model.SuiHeaderFact

/** Canonical English section names used by the card model and exported reports. */
fun canonicalSectionTitle(group: SuiSignalGroup): String = when (group) {
    SuiSignalGroup.BINDER -> "Binder services"
    SuiSignalGroup.TIMING -> "Binder timing"
    SuiSignalGroup.MOUNTS -> "Mounts"
    SuiSignalGroup.FILES -> "File artifacts"
    SuiSignalGroup.PROCESS -> "Process traces"
    SuiSignalGroup.PACKAGES -> "Packages"
    SuiSignalGroup.ENVIRONMENT -> "Environment"
    SuiSignalGroup.DIAGNOSTICS -> "Diagnostics"
    SuiSignalGroup.COVERAGE -> "Detection coverage"
}

/** Builds localized presentation copy from typed report state and typed signal provenance. */
class SuiCardCopyMapper {
    private val signalCopy = SuiSignalCopyMapper()

    fun map(report: SuiReport): SuiCardCopy = SuiCardCopy(
        title = text(SuiCopyKey.TITLE),
        subtitle = subtitle(report),
        verdict = verdict(report),
        summary = summary(report),
        headerFacts = headerFacts(report),
        sections = sections(report),
    )

    private fun subtitle(report: SuiReport): UiText = when (report.stage) {
        SuiStage.LOADING -> text(SuiCopyKey.SUBTITLE_LOADING)
        SuiStage.FAILED -> text(SuiCopyKey.SUBTITLE_FAILED)
        SuiStage.READY -> text(
            SuiCopyKey.SUBTITLE_READY,
            TextArg.Nested(plural(SuiCopyKey.SUBTITLE_BINDER_COUNT, binderCount(report), count(binderCount(report)))),
            TextArg.Nested(plural(SuiCopyKey.SUBTITLE_ARTIFACT_COUNT, artifactCount(report), count(artifactCount(report)))),
        )
    }

    private fun binderCount(report: SuiReport): Int =
        report.signals.count { it.group == SuiSignalGroup.BINDER }

    private fun artifactCount(report: SuiReport): Int = report.signals.count {
        it.group == SuiSignalGroup.FILES || it.group == SuiSignalGroup.MOUNTS || it.group == SuiSignalGroup.PROCESS
    }

    private fun verdict(report: SuiReport): UiText = when (report.stage) {
        SuiStage.LOADING -> text(SuiCopyKey.VERDICT_SCANNING)
        SuiStage.FAILED -> text(SuiCopyKey.VERDICT_SCAN_FAILED)
        SuiStage.READY -> when {
            report.anyState(SuiSignalState.DETECTED) -> text(SuiCopyKey.VERDICT_RUNTIME_DETECTED)
            report.anyState(SuiSignalState.TIMING_ANOMALY) -> text(SuiCopyKey.VERDICT_BINDER_TIMING_ANOMALY)
            report.anyState(SuiSignalState.ARTIFACT) -> text(SuiCopyKey.VERDICT_ARTIFACTS_OBSERVED)
            report.anyState(SuiSignalState.UNAVAILABLE) -> text(SuiCopyKey.VERDICT_INCOMPLETE_COVERAGE)
            !report.probed -> text(SuiCopyKey.VERDICT_NOT_EVALUATED)
            report.anyState(SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY) -> text(SuiCopyKey.VERDICT_NO_QUALIFYING_SIGNALS)
            else -> text(SuiCopyKey.VERDICT_NO_SIGNALS_OBSERVED)
        }
    }

    private fun summary(report: SuiReport): UiText = when (report.stage) {
        SuiStage.LOADING -> text(SuiCopyKey.SUMMARY_LOADING)
        SuiStage.FAILED -> report.errorMessage?.let(UiText::Literal) ?: text(SuiCopyKey.SUMMARY_FAILED_FALLBACK)
        SuiStage.READY -> when {
            report.anyState(SuiSignalState.DETECTED) -> text(SuiCopyKey.SUMMARY_DETECTED)
            report.anyState(SuiSignalState.TIMING_ANOMALY) -> text(SuiCopyKey.SUMMARY_TIMING_ANOMALY)
            report.anyState(SuiSignalState.ARTIFACT) -> text(SuiCopyKey.SUMMARY_ARTIFACT)
            report.anyState(SuiSignalState.UNAVAILABLE) -> text(SuiCopyKey.SUMMARY_UNAVAILABLE)
            !report.probed -> text(SuiCopyKey.SUMMARY_NOT_PROBED)
            report.anyState(SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY) -> text(SuiCopyKey.SUMMARY_EXPERIMENTAL_TIMING)
            else -> text(SuiCopyKey.SUMMARY_NO_EVIDENCE)
        }
    }

    private fun SuiReport.anyState(state: SuiSignalState): Boolean = signals.any { it.state == state }

    private fun sections(report: SuiReport): List<SuiSectionCopy> = SuiSignalGroup.entries.mapNotNull { group ->
        val rows = report.signals.filter { it.group == group }.map(::signalRow) +
            if (group == SuiSignalGroup.COVERAGE) scanRows(report) else emptyList()
        if (rows.isEmpty()) null else SuiSectionCopy(group, text(sectionKey(group)), rows)
    }

    private fun signalRow(signal: SuiSignal): SuiDetailRowCopy = SuiDetailRowCopy(
        label = signalCopy.label(signal.labelSemantics, signal.label),
        value = stateText(signal.state),
        status = stateStatus(signal.state),
        detail = signalCopy.detail(signal.detailSemantics, signal.detail),
        detailMonospace = true,
    )

    private fun stateText(state: SuiSignalState): UiText = text(
        when (state) {
            SuiSignalState.DETECTED -> SuiCopyKey.STATE_DETECTED
            SuiSignalState.TIMING_ANOMALY -> SuiCopyKey.STATE_TIMING_ANOMALY
            SuiSignalState.ARTIFACT -> SuiCopyKey.STATE_ARTIFACT_OBSERVED
            SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY -> SuiCopyKey.STATE_EXPERIMENTAL_KERNEL_TIMING
            SuiSignalState.CONTEXT -> SuiCopyKey.STATE_CONTEXT_ONLY
            SuiSignalState.NOT_OBSERVED -> SuiCopyKey.STATE_NOT_OBSERVED
            SuiSignalState.UNAVAILABLE -> SuiCopyKey.STATE_UNAVAILABLE
            SuiSignalState.UNSUPPORTED -> SuiCopyKey.STATE_UNSUPPORTED
            SuiSignalState.DIAGNOSTIC_UNAVAILABLE -> SuiCopyKey.STATE_DIAGNOSTIC_UNAVAILABLE
        },
    )

    private fun stateStatus(state: SuiSignalState): DetectorStatus = when (state) {
        SuiSignalState.DETECTED, SuiSignalState.TIMING_ANOMALY -> DetectorStatus.danger()
        SuiSignalState.ARTIFACT -> DetectorStatus.warning()
        SuiSignalState.NOT_OBSERVED -> DetectorStatus.allClear()
        else -> DetectorStatus.info(InfoKind.SUPPORT)
    }

    private fun headerFacts(report: SuiReport): List<SuiHeaderFactCopy> {
        val support = DetectorStatus.info(InfoKind.SUPPORT)
        if (report.stage != SuiStage.READY) {
            val loading = report.stage == SuiStage.LOADING
            val value = text(if (loading) SuiCopyKey.VALUE_PENDING else SuiCopyKey.VALUE_ERROR)
            val status = if (loading) support else DetectorStatus.info(InfoKind.ERROR)
            return SuiHeaderFact.entries.map { headerFact(it, value, status) }
        }
        val limited = !report.probed || report.anyState(SuiSignalState.UNAVAILABLE)
        val critical = report.signals.count { it.state == SuiSignalState.DETECTED || it.state == SuiSignalState.TIMING_ANOMALY }
        val review = report.signals.count { it.state == SuiSignalState.ARTIFACT }
        val binder = report.signals.filter { it.group == SuiSignalGroup.BINDER }
        val binderHits = binder.count { it.state == SuiSignalState.DETECTED }
        val binderChecked = binder.isNotEmpty() && binder.any { it.state == SuiSignalState.NOT_OBSERVED } &&
            binder.none { it.state == SuiSignalState.UNAVAILABLE }
        fun fact(key: SuiHeaderFact, count: Int, positive: DetectorStatus): SuiHeaderFactCopy =
            headerFact(
                key,
                if (count == 0 && limited) text(SuiCopyKey.VALUE_NA) else countText(count),
                if (count > 0) positive else if (limited) support else DetectorStatus.allClear(),
            )
        return listOf(
            fact(SuiHeaderFact.CRITICAL, critical, DetectorStatus.danger()),
            fact(SuiHeaderFact.REVIEW, review, DetectorStatus.warning()),
            headerFact(
                SuiHeaderFact.BINDER,
                when {
                    binderHits > 0 -> countText(binderHits)
                    binderChecked -> text(SuiCopyKey.STATE_NOT_OBSERVED)
                    else -> text(SuiCopyKey.VALUE_NA)
                },
                if (binderHits > 0) DetectorStatus.danger() else if (binderChecked) DetectorStatus.allClear() else support,
            ),
            headerFact(
                SuiHeaderFact.COVERAGE,
                when {
                    !report.probed -> text(SuiCopyKey.STATE_UNAVAILABLE)
                    limited -> text(SuiCopyKey.VALUE_PARTIAL)
                    else -> text(SuiCopyKey.VALUE_CHECKED)
                },
                if (limited) support else DetectorStatus.allClear(),
            ),
        )
    }

    private fun headerFact(fact: SuiHeaderFact, value: UiText, status: DetectorStatus): SuiHeaderFactCopy =
        SuiHeaderFactCopy(fact, text(factKey(fact)), value, status)

    private fun factKey(fact: SuiHeaderFact): SuiCopyKey = when (fact) {
        SuiHeaderFact.CRITICAL -> SuiCopyKey.FACT_CRITICAL
        SuiHeaderFact.REVIEW -> SuiCopyKey.FACT_REVIEW
        SuiHeaderFact.BINDER -> SuiCopyKey.FACT_BINDER
        SuiHeaderFact.COVERAGE -> SuiCopyKey.FACT_COVERAGE
    }

    private fun scanRows(report: SuiReport): List<SuiDetailRowCopy> {
        if (report.stage != SuiStage.READY) return emptyList()
        return listOf(
            SuiDetailRowCopy(
                label = text(SuiCopyKey.FACT_COVERAGE),
                value = when {
                    !report.probed -> text(SuiCopyKey.STATE_UNAVAILABLE)
                    report.anyState(SuiSignalState.UNAVAILABLE) -> text(SuiCopyKey.VALUE_PARTIAL)
                    else -> text(SuiCopyKey.VALUE_CHECKED)
                },
                status = if (report.probed && report.signals.none { it.state == SuiSignalState.UNAVAILABLE }) {
                    DetectorStatus.allClear()
                } else {
                    DetectorStatus.info(InfoKind.SUPPORT)
                },
                detail = report.unavailableReason?.let(UiText::Literal),
            ),
            SuiDetailRowCopy(
                label = text(SuiCopyKey.ROW_SIGNALS),
                value = countText(
                    report.signals.count {
                        it.state == SuiSignalState.DETECTED || it.state == SuiSignalState.TIMING_ANOMALY ||
                            it.state == SuiSignalState.ARTIFACT
                    },
                ),
                status = report.toDetectorStatus(),
            ),
        )
    }

    private fun sectionKey(group: SuiSignalGroup): SuiCopyKey = when (group) {
        SuiSignalGroup.BINDER -> SuiCopyKey.SECTION_BINDER
        SuiSignalGroup.TIMING -> SuiCopyKey.SECTION_TIMING
        SuiSignalGroup.MOUNTS -> SuiCopyKey.SECTION_MOUNTS
        SuiSignalGroup.FILES -> SuiCopyKey.SECTION_FILES
        SuiSignalGroup.PROCESS -> SuiCopyKey.SECTION_PROCESS
        SuiSignalGroup.PACKAGES -> SuiCopyKey.SECTION_PACKAGES
        SuiSignalGroup.ENVIRONMENT -> SuiCopyKey.SECTION_ENVIRONMENT
        SuiSignalGroup.DIAGNOSTICS -> SuiCopyKey.SECTION_DIAGNOSTICS
        SuiSignalGroup.COVERAGE -> SuiCopyKey.SECTION_COVERAGE
    }

    private fun countText(value: Int): UiText = text(SuiCopyKey.VALUE_COUNT, count(value))

    private fun count(value: Int): TextArg = TextArg.Count(value.toLong())

    private fun text(key: SuiCopyKey, vararg args: TextArg): UiText = UiText.Message(key, args.toList())

    private fun plural(key: SuiCopyKey, amount: Int, vararg args: TextArg): UiText =
        UiText.Plural(key, amount.toLong(), args.toList())
}
