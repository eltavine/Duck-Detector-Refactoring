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

package com.eltavine.duckdetector.features.lsposed.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedPlural
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderCountsCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderDialogCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderInspectorRowModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderMetricCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderMetricKind
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderMetricModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderOverviewModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderRowCopy

internal fun buildClassLoaderOverview(report: LSPosedReport): LSPosedClassLoaderOverviewModel {
    if (report.stage != LSPosedStage.READY) {
        return LSPosedClassLoaderOverviewModel(
            visible = false,
            artRegisteredCount = 0,
            jvmReachableCount = 0,
            censusGapCount = 0,
            showScopeVerificationHint = false,
            metrics = emptyList(),
            copy = buildClassLoaderCopy(
                visible = false,
                artCount = 0,
                jvmCount = 0,
                gapCount = 0,
                showScopeHint = false,
                metrics = emptyList(),
                loaderRows = emptyList(),
            ),
        )
    }

    val census = report.classLoaderCensus
    val artAvailable = report.nativeArtClassLoaderAvailable || census.artAvailable
    val artCount = if (artAvailable) {
        maxOf(report.nativeArtClassLoaderCount, census.artRegisteredCount)
    } else {
        0
    }
    val hasArtDanger = report.signals.any {
        it.probe == LSPosedProbe.ART_CLASSLOADER && it.severity == LSPosedSignalSeverity.DANGER
    }
    val hasArtWarning = report.signals.any {
        it.probe == LSPosedProbe.ART_CLASSLOADER && it.severity == LSPosedSignalSeverity.WARNING
    } || report.nativeArtClassLoaderHitCount > 0

    val artMetric = LSPosedClassLoaderMetricModel(
        kind = LSPosedClassLoaderMetricKind.ART_CLASSLINKER,
        value = if (artAvailable) artCount.toString() else "N/A",
        status = when {
            !artAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
            hasArtDanger -> DetectorStatus.danger()
            hasArtWarning -> DetectorStatus.warning()
            else -> DetectorStatus.allClear()
        },
        copy = LSPosedClassLoaderMetricCopy(
            kind = LSPosedClassLoaderMetricKind.ART_CLASSLINKER,
            label = LSPosedClassLoaderMetricKind.ART_CLASSLINKER.copyLabel(),
            value = if (artAvailable) lsposedLiteral(artCount.toString())
            else lsposedText(LSPosedCopyKey.VALUE_NA),
        ),
    )

    val hasJvmDanger = report.signals.any {
        it.probe == LSPosedProbe.CLASS_LOADER && it.severity == LSPosedSignalSeverity.DANGER
    }
    val jvmMetric = LSPosedClassLoaderMetricModel(
        kind = LSPosedClassLoaderMetricKind.JVM_REACHABLE,
        value = census.jvmReachableCount.toString(),
        status = when {
            hasJvmDanger -> DetectorStatus.danger()
            report.classLoaderHitCount > 0 -> DetectorStatus.warning()
            else -> DetectorStatus.allClear()
        },
        copy = LSPosedClassLoaderMetricCopy(
            kind = LSPosedClassLoaderMetricKind.JVM_REACHABLE,
            label = LSPosedClassLoaderMetricKind.JVM_REACHABLE.copyLabel(),
            value = lsposedLiteral(census.jvmReachableCount.toString()),
        ),
    )

    val gapMetric = LSPosedClassLoaderMetricModel(
        kind = LSPosedClassLoaderMetricKind.CENSUS_GAP,
        value = if (artAvailable && census.jvmReachableCount > 0) {
            census.censusGapCount.toString()
        } else {
            "N/A"
        },
        status = when {
            !artAvailable || census.jvmReachableCount == 0 -> DetectorStatus.info(InfoKind.SUPPORT)
            census.censusGapCount > 0 -> DetectorStatus(DetectionSeverity.INFO)
            else -> DetectorStatus.allClear()
        },
        copy = LSPosedClassLoaderMetricCopy(
            kind = LSPosedClassLoaderMetricKind.CENSUS_GAP,
            label = LSPosedClassLoaderMetricKind.CENSUS_GAP.copyLabel(),
            value = if (artAvailable && census.jvmReachableCount > 0) {
                lsposedLiteral(census.censusGapCount.toString())
            } else {
                lsposedText(LSPosedCopyKey.VALUE_NA)
            },
        ),
    )

    val inProcessHookObserved = report.classHitCount > 0 ||
        report.classLoaderHitCount > 0 ||
        report.bridgeFieldHitCount > 0 ||
        report.stackHitCount > 0

    val loaderRows = census.entries.map { entry ->
        LSPosedClassLoaderInspectorRowModel(
            groupLabel = entry.kind.label,
            className = entry.className,
            summary = entry.chainSummary,
            copy = LSPosedClassLoaderRowCopy(
                groupLabel = entry.kind.copyLabel(),
                summary = entry.chainSummaryCopy(),
            ),
        )
    }

    val visible = artAvailable || census.jvmReachableCount > 0
    val showScopeVerificationHint = !inProcessHookObserved
    return LSPosedClassLoaderOverviewModel(
        visible = visible,
        artRegisteredCount = artCount,
        jvmReachableCount = census.jvmReachableCount,
        censusGapCount = census.censusGapCount,
        showScopeVerificationHint = showScopeVerificationHint,
        metrics = listOf(artMetric, jvmMetric, gapMetric),
        loaderRows = loaderRows,
        copy = buildClassLoaderCopy(
            visible = visible,
            artCount = artCount,
            jvmCount = census.jvmReachableCount,
            gapCount = census.censusGapCount,
            showScopeHint = showScopeVerificationHint,
            metrics = listOf(artMetric, jvmMetric, gapMetric),
            loaderRows = loaderRows,
        ),
    )
}

/** Typed chain provenance; older snapshots without structured fields stay literal. */
internal fun com.eltavine.duckdetector.features.lsposed.domain.LSPosedDiscoveredClassLoader
    .chainSummaryCopy(): com.eltavine.duckdetector.core.copy.UiText {
    val depth = chainDepth
    val parent = parentPresent
    if (depth == null || parent == null) return lsposedLiteral(chainSummary)
    return lsposedText(
        LSPosedRuntimeCopyKey.RT_CLASSLOADER_CHAIN_SUMMARY,
        lsposedLiteral(depth.toString()),
        lsposedText(
            if (parent) LSPosedRuntimeCopyKey.RT_CLASSLOADER_PARENT_PRESENT
            else LSPosedRuntimeCopyKey.RT_CLASSLOADER_PARENT_ROOT,
        ),
    )
}

private fun buildClassLoaderCopy(
    visible: Boolean,
    artCount: Int,
    jvmCount: Int,
    gapCount: Int,
    showScopeHint: Boolean,
    metrics: List<LSPosedClassLoaderMetricModel>,
    loaderRows: List<LSPosedClassLoaderInspectorRowModel>,
): LSPosedClassLoaderCopy = LSPosedClassLoaderCopy(
    visible = visible,
    counts = LSPosedClassLoaderCountsCopy(artCount, jvmCount, gapCount),
    showScopeVerificationHint = showScopeHint,
    metrics = metrics.map { metric ->
        metric.copy ?: LSPosedClassLoaderMetricCopy(
            kind = metric.kind,
            label = metric.kind.copyLabel(),
            value = lsposedLiteral(metric.value),
        )
    },
    loaderRows = loaderRows.map { row ->
        row.copy ?: LSPosedClassLoaderRowCopy(
            groupLabel = lsposedLiteral(row.groupLabel),
            summary = lsposedLiteral(row.summary),
        )
    },
    scopeHintLabel = lsposedText(LSPosedCopyKey.SCOPE_HINT_LABEL),
    scopeHintBody = lsposedText(LSPosedCopyKey.SCOPE_HINT_BODY),
    censusOpenAction = lsposedPlural(
        LSPosedCopyKey.CENSUS_OPEN_ACTION,
        loaderRows.size,
    ),
    dialog = LSPosedClassLoaderDialogCopy(
        title = lsposedText(LSPosedCopyKey.CENSUS_TITLE),
        summary = lsposedText(LSPosedCopyKey.CENSUS_SUMMARY),
        close = lsposedText(LSPosedCopyKey.CENSUS_CLOSE),
        overview = lsposedText(LSPosedCopyKey.CENSUS_OVERVIEW),
        emptyTitle = lsposedText(LSPosedCopyKey.CENSUS_EMPTY_TITLE),
        emptySummary = lsposedText(LSPosedCopyKey.CENSUS_EMPTY_SUMMARY),
    ),
)
