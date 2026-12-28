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

package com.eltavine.duckdetector.features.customrom.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFindingDetail
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodOutcome
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodResult
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodSummary
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.CustomRomStage

/**
 * Localizes the Detection methods section.
 *
 * A producer that classifies its result with [CustomRomMethodKind] and
 * [CustomRomMethodResult.summaryCopy] gets labels, outcomes, and details rendered from typed report
 * fields. Results from callers without those typed fields fall back to their raw canonical text.
 */
internal class CustomRomMethodsCopyMapper {

    fun map(report: CustomRomReport): List<CustomRomRowCopy> = when (report.stage) {
        CustomRomStage.LOADING -> placeholderRows(
            status = DetectorStatus.info(InfoKind.SUPPORT),
            value = message(CustomRomCopyKey.VALUE_PENDING),
        )
        CustomRomStage.FAILED -> placeholderRows(
            status = DetectorStatus.info(InfoKind.ERROR),
            value = message(CustomRomCopyKey.VALUE_ERROR),
        )
        CustomRomStage.READY -> report.methods.map { method -> methodRow(report, method) }
    }

    private fun methodRow(report: CustomRomReport, method: CustomRomMethodResult): CustomRomRowCopy {
        val kind = method.kind ?: return CustomRomRowCopy(
            label = literal(method.label),
            value = literal(method.summary),
            status = outcomeStatus(method.outcome),
            detail = method.detail?.let { listOf(literal(it)) },
            detailMonospace = true,
        )
        return CustomRomRowCopy(
            label = message(labelKey(kind)),
            value = method.summaryCopy?.let(::summaryText) ?: literal(method.summary),
            status = outcomeStatus(method.outcome),
            detail = detail(report, kind),
            detailMonospace = true,
        )
    }

    private fun outcomeStatus(outcome: CustomRomMethodOutcome): DetectorStatus = when (outcome) {
        CustomRomMethodOutcome.CLEAN -> DetectorStatus.allClear()
        CustomRomMethodOutcome.DETECTED -> DetectorStatus.warning()
        CustomRomMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
    }

    private fun labelKey(kind: CustomRomMethodKind): CustomRomCopyKey = when (kind) {
        CustomRomMethodKind.PROPERTY_SCAN -> CustomRomCopyKey.LABEL_METHOD_PROPERTY_SCAN
        CustomRomMethodKind.BUILD_FIELD_SCAN -> CustomRomCopyKey.LABEL_METHOD_BUILD_FIELD_SCAN
        CustomRomMethodKind.MODIFICATION_SCAN -> CustomRomCopyKey.LABEL_METHOD_MODIFICATION_SCAN
        CustomRomMethodKind.PACKAGE_SCAN -> CustomRomCopyKey.LABEL_METHOD_PACKAGE_SCAN
        CustomRomMethodKind.SERVICE_SCAN -> CustomRomCopyKey.LABEL_METHOD_SERVICE_SCAN
        CustomRomMethodKind.REFLECTION_SCAN -> CustomRomCopyKey.LABEL_METHOD_REFLECTION_SCAN
        CustomRomMethodKind.MAPS_INJECTION -> CustomRomCopyKey.LABEL_METHOD_MAPS_INJECTION
        CustomRomMethodKind.NATIVE_FILES -> CustomRomCopyKey.LABEL_METHOD_NATIVE_FILES
        CustomRomMethodKind.NATIVE_POLICY -> CustomRomCopyKey.LABEL_METHOD_NATIVE_POLICY
        CustomRomMethodKind.NATIVE_SYMBOLS -> CustomRomCopyKey.LABEL_METHOD_NATIVE_SYMBOLS
        CustomRomMethodKind.NATIVE_LIBRARY -> CustomRomCopyKey.LABEL_METHOD_NATIVE_LIBRARY
    }

    private fun summaryText(summary: CustomRomMethodSummary): UiText = when (summary) {
        is CustomRomMethodSummary.HitCount -> plural(CustomRomCopyKey.PLURAL_METHOD_HITS, summary.count)
        is CustomRomMethodSummary.SignalCount -> plural(CustomRomCopyKey.PLURAL_METHOD_SIGNALS, summary.count)
        is CustomRomMethodSummary.PackageCount -> plural(CustomRomCopyKey.PLURAL_METHOD_PACKAGES, summary.count)
        is CustomRomMethodSummary.ServiceCount -> plural(CustomRomCopyKey.PLURAL_METHOD_SERVICES, summary.count)
        is CustomRomMethodSummary.TraceCount -> plural(CustomRomCopyKey.PLURAL_METHOD_TRACES, summary.count)
        CustomRomMethodSummary.Clean -> message(CustomRomCopyKey.VALUE_CLEAN)
        CustomRomMethodSummary.LayoutError -> message(CustomRomCopyKey.VALUE_LAYOUT_ERROR)
        CustomRomMethodSummary.PartialCoverage -> message(CustomRomCopyKey.VALUE_PARTIAL_COVERAGE)
        CustomRomMethodSummary.Unavailable -> message(CustomRomCopyKey.VALUE_UNAVAILABLE)
        CustomRomMethodSummary.Scoped -> message(CustomRomCopyKey.VALUE_SCOPED)
        CustomRomMethodSummary.ConstantsFound -> message(CustomRomCopyKey.VALUE_CONSTANTS_FOUND)
        CustomRomMethodSummary.Unsupported -> message(CustomRomCopyKey.VALUE_UNSUPPORTED)
        CustomRomMethodSummary.Loaded -> message(CustomRomCopyKey.VALUE_LOADED)
    }

    private fun detail(report: CustomRomReport, kind: CustomRomMethodKind): List<UiText>? = when (kind) {
        CustomRomMethodKind.PROPERTY_SCAN -> mappedLines(report.propertyFindings) { finding ->
            message(CustomRomCopyKey.DETAIL_METHOD_FIELD_EQUALS, raw(finding.signal), raw(finding.detail))
        }
        CustomRomMethodKind.BUILD_FIELD_SCAN -> mappedLines(report.buildFindings) { finding ->
            message(CustomRomCopyKey.DETAIL_METHOD_FIELD_EQUALS, raw(finding.signal), raw(finding.detail))
        }
        CustomRomMethodKind.MODIFICATION_SCAN -> modificationDetail(report)
        CustomRomMethodKind.PACKAGE_SCAN -> when {
            report.packageFindings.isNotEmpty() -> mappedLines(report.packageFindings) { finding ->
                message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw(finding.signal), raw(finding.detail))
            }
            report.packageVisibility == CustomRomPackageVisibility.RESTRICTED ->
                listOf(message(CustomRomCopyKey.DETAIL_METHOD_PACKAGE_SCOPED))
            report.packageVisibility == CustomRomPackageVisibility.UNKNOWN ->
                listOf(message(CustomRomCopyKey.DETAIL_METHOD_PACKAGE_UNKNOWN))
            else -> null
        }
        CustomRomMethodKind.SERVICE_SCAN -> buildList {
            add(
                if (report.serviceScanAvailable) {
                    message(CustomRomCopyKey.DETAIL_METHOD_SERVICES_LISTED, count(report.listedServiceCount))
                } else {
                    message(CustomRomCopyKey.DETAIL_METHOD_SERVICES_UNAVAILABLE)
                },
            )
            report.serviceFindings.forEach { finding ->
                add(message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw(finding.signal), raw(finding.detail)))
            }
        }
        CustomRomMethodKind.REFLECTION_SCAN -> mappedLines(report.reflectionFindings) { finding ->
            message(CustomRomCopyKey.DETAIL_METHOD_FIELD_EQUALS, raw(finding.signal), raw(finding.detail))
        }
        CustomRomMethodKind.MAPS_INJECTION -> resourceInjectionDetail(report)
        CustomRomMethodKind.NATIVE_FILES -> nativeFilesDetail(report)
        CustomRomMethodKind.NATIVE_POLICY -> policyDetail(report)
        CustomRomMethodKind.NATIVE_SYMBOLS -> when {
            report.symbolFindings.isNotEmpty() -> mappedLines(report.symbolFindings) { finding ->
                message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw(finding.signal), raw(finding.detail))
            }
            !report.nativeAvailable -> listOf(message(CustomRomCopyKey.DETAIL_METHOD_NATIVE_FRAMEWORK_UNAVAILABLE))
            !report.symbolScanAvailable -> listOf(message(CustomRomCopyKey.DETAIL_SYMBOLS_UNSUPPORTED))
            else -> null
        }
        CustomRomMethodKind.NATIVE_LIBRARY -> null
    }

    private fun modificationDetail(report: CustomRomReport): List<UiText>? {
        val lines = mutableListOf<UiText>()
        if (report.modificationFindings.isNotEmpty()) {
            report.modificationFindings.forEach { finding ->
                if (finding.copy == null) {
                    lines += message(
                        CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_FINDING,
                        raw(finding.category),
                        raw(finding.signal),
                        raw(finding.summary),
                        raw(finding.detail),
                    )
                } else {
                    lines += message(
                        CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_FINDING,
                        nested(modificationCategoryCopy(finding) ?: literal(finding.category)),
                        raw(finding.signal),
                        nested(modificationSummaryCopy(finding) ?: literal(finding.summary)),
                        nested(modificationDetailCopy(finding)),
                    )
                }
            }
            if (report.propertyAreaParseFailures > 0) {
                lines += message(
                    CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_UNVALIDATED,
                    count(report.propertyAreaParseFailures),
                )
            }
            if (report.propertyAreaOverlapContexts.isNotEmpty()) {
                lines += message(
                    CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_OVERLAP,
                    raw(report.propertyAreaOverlapContexts.joinToString()),
                )
            }
            return lines
        }
        if (report.propertyAreaParseFailures > 0) {
            lines += message(
                CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_COVERAGE_ERROR,
                count(report.propertyAreaParseFailures),
            )
            if (report.propertyAreaOverlapContexts.isNotEmpty()) {
                lines += message(
                    CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_OVERLAP,
                    raw(report.propertyAreaOverlapContexts.joinToString()),
                )
            }
            return lines
        }
        if (report.propertyAreaAvailable) {
            return listOf(
                cleanModificationDetailCopy(
                    checkedModificationPropertyCount = report.checkedModificationPropertyCount,
                    propertyAreaContextCount = report.propertyAreaContextCount,
                ),
            )
        }
        return listOf(message(CustomRomCopyKey.DETAIL_MODIFICATION_UNAVAILABLE))
    }

    private fun resourceInjectionDetail(report: CustomRomReport): List<UiText>? =
        report.resourceInjectionFindings.takeIf { it.isNotEmpty() }?.flatMap { finding ->
            val detail = finding.detailCopy as? CustomRomFindingDetail.ResourceMapInjection
                ?: return@flatMap listOf(
                    message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw(finding.signal), raw(finding.detail)),
                )
            resourceMapDetailLines(detail).mapIndexed { index, line ->
                if (index == 0) {
                    message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw(finding.signal), nested(line))
                } else {
                    line
                }
            }
        }

    private fun policyDetail(report: CustomRomReport): List<UiText>? =
        report.policyFindings.takeIf { it.isNotEmpty() }?.map { policyFindingLine(report, it) }

    private fun policyFindingLine(report: CustomRomReport, finding: CustomRomFinding): UiText {
        val label = finding.romLabel ?: report.detectedRomLabels[finding.romName]
        val hits = finding.detailCopy as? CustomRomFindingDetail.PolicyHits
        if (label == null && hits == null) {
            return message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw(finding.romName), raw(finding.detail))
        }
        val name = romLabelCopy(label) ?: literal(finding.romName)
        val detail = hits?.let(::policyHitsCopy) ?: literal(finding.detail)
        return message(CustomRomCopyKey.DETAIL_METHOD_COLON, nested(name), nested(detail))
    }

    private fun nativeFilesDetail(report: CustomRomReport): List<UiText>? = buildList {
        report.platformFileFindings.forEach { finding ->
            add(message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw(finding.romName), raw(finding.detail)))
        }
        report.recoveryScripts.forEach { script ->
            add(message(CustomRomCopyKey.DETAIL_METHOD_SCRIPT, raw(script)))
        }
        report.overlayFindings.forEach { finding ->
            add(message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw(finding.romName), raw(finding.detail)))
        }
    }.ifEmpty { null }

    private fun <T> mappedLines(items: List<T>, transform: (T) -> UiText): List<UiText>? =
        items.takeIf { it.isNotEmpty() }?.map(transform)

    private fun placeholderRows(status: DetectorStatus, value: UiText): List<CustomRomRowCopy> =
        METHOD_LABELS.map { label -> CustomRomRowCopy(message(label), value, status) }

    private companion object {
        val METHOD_LABELS = listOf(
            CustomRomCopyKey.LABEL_METHOD_PROPERTY_SCAN,
            CustomRomCopyKey.LABEL_METHOD_BUILD_FIELD_SCAN,
            CustomRomCopyKey.LABEL_METHOD_MODIFICATION_SCAN,
            CustomRomCopyKey.LABEL_METHOD_PACKAGE_SCAN,
            CustomRomCopyKey.LABEL_METHOD_SERVICE_SCAN,
            CustomRomCopyKey.LABEL_METHOD_REFLECTION_SCAN,
            CustomRomCopyKey.LABEL_METHOD_MAPS_INJECTION,
            CustomRomCopyKey.LABEL_METHOD_NATIVE_FILES,
            CustomRomCopyKey.LABEL_METHOD_NATIVE_POLICY,
            CustomRomCopyKey.LABEL_METHOD_NATIVE_SYMBOLS,
            CustomRomCopyKey.LABEL_METHOD_NATIVE_LIBRARY,
        )
    }
}
