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

package com.eltavine.duckdetector.features.sui.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.sui.domain.SuiSignalGroup
import com.eltavine.duckdetector.features.sui.domain.SuiSignal
import com.eltavine.duckdetector.features.sui.domain.SuiReport
import com.eltavine.duckdetector.features.sui.domain.SuiStage
import com.eltavine.duckdetector.features.sui.domain.SuiSignalState
import com.eltavine.duckdetector.features.sui.domain.toDetectorStatus
import com.eltavine.duckdetector.features.sui.presentation.model.SuiCardModel
import com.eltavine.duckdetector.features.sui.presentation.model.SuiDetailRowModel
import com.eltavine.duckdetector.features.sui.presentation.model.SuiHeaderFact
import com.eltavine.duckdetector.features.sui.presentation.model.SuiHeaderFactModel
import com.eltavine.duckdetector.features.sui.presentation.model.SuiSectionModel

/** Words and rows of the Sui card; the verdict itself comes from the domain layer. */
class SuiCardModelMapper {

    fun map(report: SuiReport): SuiCardModel = SuiCardModel(
        title = TITLE,
        subtitle = when (report.stage) {
            SuiStage.LOADING -> "Binder + timing + mounts + artifacts"
            SuiStage.FAILED -> "Sui scan failed"
            SuiStage.READY -> "${report.signals.count { it.group == SuiSignalGroup.BINDER }} Binder · ${report.signals.count { it.group == SuiSignalGroup.FILES || it.group == SuiSignalGroup.MOUNTS || it.group == SuiSignalGroup.PROCESS }} artifact checks"
        },
        status = report.toDetectorStatus(),
        verdict = verdict(report),
        summary = summary(report),
        headerFacts = headerFacts(report),
        sections = SuiSignalGroup.entries.mapNotNull { group ->
            val rows = report.signals.filter { it.group == group }.map(::row) +
                if (group == SuiSignalGroup.COVERAGE) scanRows(report) else emptyList()
            if (rows.isEmpty()) null else SuiSectionModel(group, rows)
        },
    )

    private fun row(signal: SuiSignal) = SuiDetailRowModel(
        label = signal.label,
        value = when (signal.state) {
            SuiSignalState.DETECTED -> "Detected"
            SuiSignalState.TIMING_ANOMALY -> "Timing anomaly"
            SuiSignalState.ARTIFACT -> "Artifact observed"
            SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY -> "Experimental kernel timing"
            SuiSignalState.CONTEXT -> "Context only"
            SuiSignalState.NOT_OBSERVED -> "Not observed"
            SuiSignalState.UNAVAILABLE -> "Unavailable"
            SuiSignalState.UNSUPPORTED -> "Unsupported"
            SuiSignalState.DIAGNOSTIC_UNAVAILABLE -> "Diagnostic unavailable"
        },
        status = when (signal.state) {
            SuiSignalState.DETECTED, SuiSignalState.TIMING_ANOMALY -> DetectorStatus.danger()
            SuiSignalState.ARTIFACT, SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY -> DetectorStatus.warning()
            SuiSignalState.NOT_OBSERVED -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        },
        detail = signal.detail,
        detailMonospace = true,
    )

    private fun headerFacts(report: SuiReport): List<SuiHeaderFactModel> {
        val support = DetectorStatus.info(InfoKind.SUPPORT)
        if (report.stage != SuiStage.READY) {
            val loading = report.stage == SuiStage.LOADING
            return SuiHeaderFact.entries.map {
                SuiHeaderFactModel(it, if (loading) "Pending" else "Error",
                    if (loading) support else DetectorStatus.info(InfoKind.ERROR))
            }
        }
        val limited = !report.probed || report.signals.any { it.state == SuiSignalState.UNAVAILABLE }
        val critical = report.signals.count { it.state == SuiSignalState.DETECTED || it.state == SuiSignalState.TIMING_ANOMALY }
        val review = report.signals.count { it.state == SuiSignalState.ARTIFACT || it.state == SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY }
        val binder = report.signals.filter { it.group == SuiSignalGroup.BINDER }
        val binderHits = binder.count { it.state == SuiSignalState.DETECTED }
        val binderChecked = binder.isNotEmpty() && binder.any { it.state == SuiSignalState.NOT_OBSERVED } &&
            binder.none { it.state == SuiSignalState.UNAVAILABLE }
        fun fact(key: SuiHeaderFact, count: Int, positive: DetectorStatus) = SuiHeaderFactModel(
            key, if (count == 0 && limited) "N/A" else count.toString(),
            if (count > 0) positive else if (limited) support else DetectorStatus.allClear(),
        )
        return listOf(
            fact(SuiHeaderFact.CRITICAL, critical, DetectorStatus.danger()),
            fact(SuiHeaderFact.REVIEW, review, DetectorStatus.warning()),
            SuiHeaderFactModel(SuiHeaderFact.BINDER,
                if (binderHits > 0) binderHits.toString() else if (binderChecked) "Not observed" else "N/A",
                if (binderHits > 0) DetectorStatus.danger() else if (binderChecked) DetectorStatus.allClear() else support),
            SuiHeaderFactModel(SuiHeaderFact.COVERAGE,
                if (!report.probed) "Unavailable" else if (limited) "Partial" else "Checked",
                if (limited) support else DetectorStatus.allClear()),
        )
    }

    private fun verdict(report: SuiReport): String = when (report.stage) {
        SuiStage.LOADING -> "Scanning"
        SuiStage.FAILED -> "Scan failed"
        SuiStage.READY -> when {
            report.signals.any { it.state == SuiSignalState.DETECTED } -> "Sui runtime detected"
            report.signals.any { it.state == SuiSignalState.TIMING_ANOMALY } -> "Sui Binder timing anomaly"
            report.signals.any { it.state == SuiSignalState.ARTIFACT } -> "Sui artifacts observed"
            report.signals.any { it.state == SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY } -> "Experimental Sui timing warning"
            report.signals.any { it.state == SuiSignalState.UNAVAILABLE } -> "Incomplete coverage"
            !report.probed -> "Not evaluated"
            else -> "No signals observed"
        }
    }

    private fun summary(report: SuiReport): String = when (report.stage) {
        SuiStage.LOADING -> "Collecting evidence."
        SuiStage.FAILED -> report.errorMessage ?: "The scan failed before it collected any evidence."
        SuiStage.READY -> when {
            report.signals.any { it.state == SuiSignalState.DETECTED } -> "The Sui bridge returned a Binder or the legacy callback matched; see the descriptor evidence."
            report.signals.any { it.state == SuiSignalState.TIMING_ANOMALY } -> "Original Sui timing threshold exceeded; heuristic evidence, not a confirmed Binder endpoint."
            report.signals.any { it.state == SuiSignalState.ARTIFACT } -> "Sui-specific artifacts were observed; they do not alone establish a running server."
            report.signals.any { it.state == SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY } -> "Experimental Binder kernel timing exceeded a proxy-control cutoff on a known research build; this does not establish Sui presence."
            report.signals.any { it.state == SuiSignalState.UNAVAILABLE } -> "Some probes could not complete; no absence claim is made."
            !report.probed -> "No probe could observe the device, so the absence of signals says nothing."
            else -> "No Sui-specific evidence was observed. Hidden or unsupported runtimes may not be visible."
        }
    }

    private fun scanRows(report: SuiReport): List<SuiDetailRowModel> {
        if (report.stage != SuiStage.READY) {
            return emptyList()
        }
        return listOf(
            SuiDetailRowModel(
                label = "Coverage",
                value = when {
                    !report.probed -> "Unavailable"
                    report.signals.any { it.state == SuiSignalState.UNAVAILABLE } -> "Partial"
                    else -> "Checked"
                },
                status = if (report.probed && report.signals.none { it.state == SuiSignalState.UNAVAILABLE })
                    DetectorStatus.allClear() else DetectorStatus.info(InfoKind.SUPPORT),
                detail = report.unavailableReason,
            ),
            SuiDetailRowModel(
                label = "Signals",
                value = report.signals.count { it.state == SuiSignalState.DETECTED || it.state == SuiSignalState.TIMING_ANOMALY || it.state == SuiSignalState.ARTIFACT || it.state == SuiSignalState.EXPERIMENTAL_TIMING_ANOMALY }.toString(),
                status = report.toDetectorStatus(),
            ),
        )
    }

    private companion object {
        const val TITLE = "Sui"
    }
}
