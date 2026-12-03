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
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderInspectorRowModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderMetricKind
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderMetricModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderOverviewModel

internal fun buildClassLoaderOverview(report: LSPosedReport): LSPosedClassLoaderOverviewModel {
    if (report.stage != LSPosedStage.READY) {
        return LSPosedClassLoaderOverviewModel(
            visible = false,
            artRegisteredCount = 0,
            jvmReachableCount = 0,
            detachedArtCount = 0,
            showScopeVerificationHint = false,
            metrics = emptyList(),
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
    )

    val detachedMetric = LSPosedClassLoaderMetricModel(
        kind = LSPosedClassLoaderMetricKind.DETACHED_IN_ART,
        value = if (artAvailable && census.jvmReachableCount > 0) {
            census.detachedArtCount.toString()
        } else {
            "N/A"
        },
        status = when {
            !artAvailable || census.jvmReachableCount == 0 -> DetectorStatus.info(InfoKind.SUPPORT)
            census.detachedArtCount >= 8 -> DetectorStatus.danger()
            census.detachedArtCount >= 4 -> DetectorStatus.warning()
            else -> DetectorStatus.allClear()
        },
    )

    val inProcessHookObserved = report.classHitCount > 0 ||
        report.classLoaderHitCount > 0 ||
        report.bridgeFieldHitCount > 0 ||
        report.stackHitCount > 0 ||
        report.nativeArtClassLoaderHitCount > 0

    val loaderRows = census.entries.map { entry ->
        LSPosedClassLoaderInspectorRowModel(
            groupLabel = entry.kind.label,
            className = entry.className,
            summary = entry.chainSummary,
        )
    }

    return LSPosedClassLoaderOverviewModel(
        visible = artAvailable || census.jvmReachableCount > 0,
        artRegisteredCount = artCount,
        jvmReachableCount = census.jvmReachableCount,
        detachedArtCount = census.detachedArtCount,
        showScopeVerificationHint = !inProcessHookObserved,
        metrics = listOf(artMetric, jvmMetric, detachedMetric),
        loaderRows = loaderRows,
    )
}
