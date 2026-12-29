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

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import com.eltavine.duckdetector.features.lsposed.domain.toDetectorStatus
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedCardCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedCardModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderCountsCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderDialogCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderMetricCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderOverviewModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderRowCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedDetailRowModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedRowCopy
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedSectionTitlesCopy

class LSPosedCardModelMapper {

    fun map(report: LSPosedReport): LSPosedCardModel {
        val headerFacts = buildHeaderFacts(report)
        val runtimeRows = buildRowsForGroup(report, LSPosedSignalGroup.RUNTIME, "Runtime probes")
        val binderRows = buildRowsForGroup(report, LSPosedSignalGroup.BINDER, "Binder probes")
        val packageRows = buildRowsForGroup(report, LSPosedSignalGroup.PACKAGES, "Packages")
        val policyRows = buildRowsForGroup(report, LSPosedSignalGroup.POLICY, "SELinux policy")
        val nativeRows = buildRowsForGroup(report, LSPosedSignalGroup.NATIVE, "Native traces")
        val (impactItems, impactCopy) = buildImpactItems(report).unzip()
        val methodRows = buildMethodRows(report)
        val scanRows = buildScanRows(report)
        val classLoaderOverview = buildClassLoaderOverview(report)
        return LSPosedCardModel(
            title = "LSPosed",
            subtitle = buildSubtitle(report),
            status = report.toDetectorStatus(),
            verdict = buildVerdict(report),
            summary = buildSummary(report),
            headerFacts = headerFacts,
            runtimeRows = runtimeRows,
            binderRows = binderRows,
            packageRows = packageRows,
            policyRows = policyRows,
            nativeRows = nativeRows,
            impactItems = impactItems,
            methodRows = methodRows,
            scanRows = scanRows,
            classLoaderOverview = classLoaderOverview,
            copy = LSPosedCardCopy(
                title = lsposedText(LSPosedCopyKey.TITLE),
                subtitle = buildSubtitleCopy(report),
                verdict = buildVerdictCopy(report),
                summary = buildSummaryCopy(report),
                sections = buildSectionTitlesCopy(),
                headerFacts = buildHeaderFactsCopy(report),
                runtimeRows = runtimeRows.map { it.toCopy() },
                binderRows = binderRows.map { it.toCopy() },
                packageRows = packageRows.map { it.toCopy() },
                policyRows = policyRows.map { it.toCopy() },
                nativeRows = nativeRows.map { it.toCopy() },
                impactItems = impactCopy,
                methodRows = methodRows.map { it.toCopy() },
                scanRows = scanRows.map { it.toCopy() },
                classLoader = classLoaderOverview.toCopy(),
            ),
        )
    }

    private fun LSPosedDetailRowModel.toCopy(): LSPosedRowCopy = copy ?: LSPosedRowCopy(
        label = lsposedLiteral(label),
        value = lsposedLiteral(value),
        detail = detail?.let(::lsposedLiteral),
    )

    private fun LSPosedClassLoaderOverviewModel.toCopy(): LSPosedClassLoaderCopy =
        copy ?: LSPosedClassLoaderCopy(
            visible = visible,
            counts = LSPosedClassLoaderCountsCopy(
                artRegisteredCount = artRegisteredCount,
                jvmReachableCount = jvmReachableCount,
                censusGapCount = censusGapCount,
            ),
            showScopeVerificationHint = showScopeVerificationHint,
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
            censusOpenAction = lsposedText(LSPosedCopyKey.CENSUS_OPEN_ACTION, lsposedLiteral(loaderRows.size.toString())),
            dialog = LSPosedClassLoaderDialogCopy(
                title = lsposedText(LSPosedCopyKey.CENSUS_TITLE),
                summary = lsposedText(LSPosedCopyKey.CENSUS_SUMMARY),
                close = lsposedText(LSPosedCopyKey.CENSUS_CLOSE),
                overview = lsposedText(LSPosedCopyKey.CENSUS_OVERVIEW),
                emptyTitle = lsposedText(LSPosedCopyKey.CENSUS_EMPTY_TITLE),
                emptySummary = lsposedText(LSPosedCopyKey.CENSUS_EMPTY_SUMMARY),
            ),
        )
}

private fun buildSectionTitlesCopy(): LSPosedSectionTitlesCopy = LSPosedSectionTitlesCopy(
    classLoaderCensus = lsposedText(LSPosedCopyKey.SECTION_CLASSLOADER_CENSUS),
    runtimeChecks = lsposedText(LSPosedCopyKey.SECTION_RUNTIME_CHECKS),
    binderServices = lsposedText(LSPosedCopyKey.SECTION_BINDER_SERVICES),
    packagesModules = lsposedText(LSPosedCopyKey.SECTION_PACKAGES_MODULES),
    seLinuxPolicy = lsposedText(LSPosedCopyKey.SECTION_SELINUX_POLICY),
    nativeTraces = lsposedText(LSPosedCopyKey.SECTION_NATIVE_TRACES),
    impact = lsposedText(LSPosedCopyKey.SECTION_IMPACT),
    detectionMethods = lsposedText(LSPosedCopyKey.SECTION_DETECTION_METHODS),
    scanSummary = lsposedText(LSPosedCopyKey.SECTION_SCAN_SUMMARY),
)
