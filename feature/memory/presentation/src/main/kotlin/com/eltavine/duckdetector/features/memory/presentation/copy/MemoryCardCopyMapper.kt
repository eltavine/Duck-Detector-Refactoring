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

package com.eltavine.duckdetector.features.memory.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFailureKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import com.eltavine.duckdetector.features.memory.domain.toDetectorStatus
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryHeaderFact
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon

class MemoryCardCopyMapper {

    fun map(report: MemoryReport): MemoryCardCopy {
        return MemoryCardCopy(
            title = copyText(MemoryCopyKey.TITLE),
            subtitle = buildSubtitle(report),
            verdict = buildVerdict(report),
            summary = buildSummary(report),
            sections = MemorySectionsCopy(
                integrity = copyText(MemoryCopyKey.SECTION_INTEGRITY),
                hooks = copyText(MemoryCopyKey.SECTION_HOOKS),
                mappings = copyText(MemoryCopyKey.SECTION_MAPPINGS),
                loader = copyText(MemoryCopyKey.SECTION_LOADER),
                impact = copyText(MemoryCopyKey.SECTION_IMPACT),
                methods = copyText(MemoryCopyKey.SECTION_METHODS),
                scan = copyText(MemoryCopyKey.SECTION_SCAN),
            ),
            headerFacts = buildHeaderFacts(report),
            hookRows = buildSectionRows(
                report,
                setOf(MemoryFindingSection.HOOK),
                MemoryCopyKey.ROW_HOOKS,
            ),
            mappingRows = buildSectionRows(
                report,
                setOf(MemoryFindingSection.MAPS, MemoryFindingSection.FD),
                MemoryCopyKey.ROW_MAPPINGS,
            ),
            loaderRows = buildSectionRows(
                report,
                setOf(MemoryFindingSection.SIGNAL, MemoryFindingSection.VDSO, MemoryFindingSection.LINKER),
                MemoryCopyKey.ROW_LOADER,
            ),
            impactItems = buildImpactItems(report),
            methodRows = MemoryMethodCopyMapper.mapRows(report),
            scanRows = MemoryMethodCopyMapper.mapScanRows(report),
            integrity = buildIntegrityCopy(report),
            inspector = buildInspectorCopy(report),
        )
    }

    private fun buildSubtitle(report: MemoryReport): UiText = when (report.stage) {
        MemoryStage.LOADING -> copyText(MemoryCopyKey.SUBTITLE_LOADING)
        MemoryStage.FAILED -> copyText(MemoryCopyKey.SUBTITLE_FAILED)
        MemoryStage.READY -> copyText(
            MemoryCopyKey.SUBTITLE_READY,
            countArg(MemoryMethod.entries.size),
        )
    }

    private fun buildVerdict(report: MemoryReport): UiText = when (report.stage) {
        MemoryStage.LOADING -> copyText(MemoryCopyKey.VERDICT_LOADING)
        MemoryStage.FAILED -> copyText(MemoryCopyKey.VERDICT_FAILED)
        MemoryStage.READY -> when {
            report.dangerFindingCount > 0 -> copyPlural(
                MemoryCopyKey.VERDICT_DANGER,
                report.dangerFindingCount,
                countArg(report.dangerFindingCount),
            )
            report.reviewFindingCount > 0 -> copyText(MemoryCopyKey.VERDICT_REVIEW)
            report.reducedCoverage() -> copyText(MemoryCopyKey.VERDICT_REDUCED)
            else -> copyText(MemoryCopyKey.VERDICT_CLEAN)
        }
    }

    private fun buildSummary(report: MemoryReport): UiText = when (report.stage) {
        MemoryStage.LOADING -> copyText(MemoryCopyKey.SUMMARY_LOADING)
        MemoryStage.FAILED -> failedDiagnosticCopy(
            report,
            fallback = MemoryCopyKey.SUMMARY_FAILED_FALLBACK,
            nativeUnavailable = MemoryCopyKey.SUMMARY_FAILED_NATIVE_SNAPSHOT,
            nativeUnavailableDetail = MemoryCopyKey.SUMMARY_FAILED_NATIVE_SNAPSHOT_DETAIL,
        )
        MemoryStage.READY -> when {
            report.dangerFindingCount > 0 -> copyText(MemoryCopyKey.SUMMARY_DANGER)
            report.reviewFindingCount > 0 -> copyText(MemoryCopyKey.SUMMARY_REVIEW)
            report.reducedCoverage() -> copyText(MemoryCopyKey.SUMMARY_REDUCED)
            else -> copyText(MemoryCopyKey.SUMMARY_CLEAN)
        }
    }

    private fun failedDiagnosticCopy(
        report: MemoryReport,
        fallback: MemoryCopyKey,
        nativeUnavailable: MemoryCopyKey,
        nativeUnavailableDetail: MemoryCopyKey,
    ): UiText = when (report.failureKind) {
        MemoryFailureKind.MESSAGE -> report.errorMessage?.let(::literalText) ?: copyText(fallback)
        MemoryFailureKind.SCAN_FAILED -> copyText(fallback)
        MemoryFailureKind.NATIVE_SNAPSHOT_UNAVAILABLE -> report.failureDetail
            ?.takeIf { it.isNotBlank() }
            ?.let { copyText(nativeUnavailableDetail, TextArg.Literal(it)) }
            ?: copyText(nativeUnavailable)
    }

    private fun MemoryReport.reducedCoverage(): Boolean =
        !nativeAvailable || methods.any { it.outcome == MemoryMethodOutcome.SUPPORT }

    private fun buildHeaderFacts(report: MemoryReport): List<MemoryHeaderFactCopy> = when (report.stage) {
        MemoryStage.LOADING -> placeholderFacts(
            copyText(MemoryCopyKey.VALUE_PENDING),
            DetectorStatus.info(InfoKind.SUPPORT),
        )
        MemoryStage.FAILED -> placeholderFacts(
            copyText(MemoryCopyKey.VALUE_ERROR),
            DetectorStatus.info(InfoKind.ERROR),
        )
        MemoryStage.READY -> {
            val runtimeFindingCount = report.mappingFindingCount + report.loaderFindingCount
            listOf(
                headerFact(
                    fact = MemoryHeaderFact.CRITICAL,
                    value = when {
                        report.dangerFindingCount > 0 -> countText(report.dangerFindingCount)
                        report.nativeAvailable -> copyText(MemoryCopyKey.VALUE_CLEAN)
                        else -> notAvailable()
                    },
                    status = when {
                        report.dangerFindingCount > 0 -> DetectorStatus.danger()
                        report.nativeAvailable -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                headerFact(
                    fact = MemoryHeaderFact.REVIEW,
                    value = when {
                        report.reviewFindingCount > 0 -> countText(report.reviewFindingCount)
                        report.nativeAvailable -> copyText(MemoryCopyKey.VALUE_CLEAN)
                        else -> notAvailable()
                    },
                    status = when {
                        report.reviewFindingCount > 0 -> DetectorStatus.warning()
                        report.nativeAvailable -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                headerFact(
                    fact = MemoryHeaderFact.HOOKS,
                    value = when {
                        report.hookFindingCount > 0 -> countText(report.hookFindingCount)
                        report.modifiedFunctionCount > 0 -> countText(report.modifiedFunctionCount)
                        !report.nativeAvailable -> notAvailable()
                        else -> copyText(MemoryCopyKey.VALUE_CLEAN)
                    },
                    status = when {
                        report.hookFindingCount > 0 -> DetectorStatus.danger()
                        report.modifiedFunctionCount > 0 -> DetectorStatus.warning()
                        !report.nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
                headerFact(
                    fact = MemoryHeaderFact.RUNTIME,
                    value = when {
                        runtimeFindingCount > 0 -> countText(runtimeFindingCount)
                        !report.nativeAvailable -> notAvailable()
                        else -> copyText(MemoryCopyKey.VALUE_CLEAN)
                    },
                    status = when {
                        runtimeFindingCount > 0 -> report.toDetectorStatus()
                        !report.nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
            )
        }
    }

    private fun headerFact(
        fact: MemoryHeaderFact,
        value: UiText,
        status: DetectorStatus,
    ): MemoryHeaderFactCopy = MemoryHeaderFactCopy(
        fact = fact,
        label = copyText(fact.copyKey()),
        value = value,
        status = status,
    )

    private fun placeholderFacts(value: UiText, status: DetectorStatus): List<MemoryHeaderFactCopy> =
        MemoryHeaderFact.entries.map { headerFact(it, value, status) }

    private fun MemoryHeaderFact.copyKey(): MemoryCopyKey = when (this) {
        MemoryHeaderFact.CRITICAL -> MemoryCopyKey.VALUE_CRITICAL
        MemoryHeaderFact.REVIEW -> MemoryCopyKey.VALUE_REVIEW
        MemoryHeaderFact.HOOKS -> MemoryCopyKey.FACT_HOOKS
        MemoryHeaderFact.RUNTIME -> MemoryCopyKey.FACT_RUNTIME
    }

    private fun notAvailable(): UiText = copyText(MemoryCopyKey.VALUE_NOT_AVAILABLE)

    private fun buildSectionRows(
        report: MemoryReport,
        sections: Set<MemoryFindingSection>,
        fallbackLabel: MemoryCopyKey,
    ): List<MemoryRowCopy> = when (report.stage) {
        MemoryStage.LOADING -> placeholderRows(
            fallbackLabel = fallbackLabel,
            status = DetectorStatus.info(InfoKind.SUPPORT),
            value = copyText(MemoryCopyKey.VALUE_PENDING),
        )
        MemoryStage.FAILED -> placeholderRows(
            fallbackLabel = fallbackLabel,
            status = DetectorStatus.info(InfoKind.ERROR),
            value = copyText(MemoryCopyKey.VALUE_ERROR),
        )
        MemoryStage.READY -> {
            val rows = report.findings.filter { it.section in sections }.map { it.toRowCopy() }
            if (rows.isNotEmpty()) {
                rows
            } else {
                listOf(
                    MemoryRowCopy(
                        label = copyText(fallbackLabel),
                        value = if (report.nativeAvailable) {
                            copyText(MemoryCopyKey.VALUE_CLEAN)
                        } else {
                            copyText(MemoryCopyKey.VALUE_UNAVAILABLE)
                        },
                        status = if (report.nativeAvailable) {
                            DetectorStatus.allClear()
                        } else {
                            DetectorStatus.info(InfoKind.SUPPORT)
                        },
                        detail = copyText(
                            if (report.nativeAvailable) {
                                MemoryCopyKey.SLICE_CLEAN_DETAIL
                            } else {
                                MemoryCopyKey.SLICE_UNAVAILABLE_DETAIL
                            },
                        ),
                    ),
                )
            }
        }
    }

    private fun placeholderRows(
        fallbackLabel: MemoryCopyKey,
        status: DetectorStatus,
        value: UiText,
    ): List<MemoryRowCopy> = listOf(
        MemoryRowCopy(label = copyText(fallbackLabel), value = value, status = status),
    )

    private fun MemoryFinding.toRowCopy(): MemoryRowCopy {
        val typed = copy
        return MemoryRowCopy(
            label = typed?.label?.toCopyText() ?: literalText(label),
            value = copyText(severity.copyKey()),
            status = severity.status(),
            detail = typed?.detail?.toCopyText() ?: literalText(detail),
            detailMonospace = detailMonospace,
            icon = section.rowIcon(),
        )
    }

    private fun MemoryFindingSection.rowIcon(): MemoryRowIcon? = when (this) {
        MemoryFindingSection.VDSO -> MemoryRowIcon.VDSO
        MemoryFindingSection.SIGNAL -> MemoryRowIcon.SIGNAL_HANDLER
        else -> null
    }

    private fun buildImpactItems(report: MemoryReport): List<MemoryImpactCopy> = when (report.stage) {
        MemoryStage.LOADING -> listOf(
            MemoryImpactCopy(
                text = copyText(MemoryCopyKey.IMPACT_GATHERING),
                status = DetectorStatus.info(InfoKind.SUPPORT),
            ),
        )
        MemoryStage.FAILED -> listOf(
            MemoryImpactCopy(
                text = failedDiagnosticCopy(
                    report,
                    fallback = MemoryCopyKey.IMPACT_FAILED_FALLBACK,
                    nativeUnavailable = MemoryCopyKey.IMPACT_FAILED_NATIVE_SNAPSHOT,
                    nativeUnavailableDetail = MemoryCopyKey.IMPACT_FAILED_NATIVE_SNAPSHOT_DETAIL,
                ),
                status = DetectorStatus.info(InfoKind.ERROR),
            ),
        )
        MemoryStage.READY -> when {
            report.dangerFindingCount > 0 -> listOf(
                MemoryImpactCopy(
                    text = copyText(MemoryCopyKey.IMPACT_DANGER_DIRECT),
                    status = DetectorStatus.danger(),
                ),
                MemoryImpactCopy(
                    text = copyText(MemoryCopyKey.IMPACT_DANGER_SCOPE),
                    status = DetectorStatus.warning(),
                ),
            )
            report.reviewFindingCount > 0 -> listOf(
                MemoryImpactCopy(
                    text = copyText(MemoryCopyKey.IMPACT_REVIEW_WEAKER),
                    status = DetectorStatus.warning(),
                ),
                MemoryImpactCopy(
                    text = copyText(MemoryCopyKey.IMPACT_REVIEW_HYGIENE),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )
            else -> listOf(
                MemoryImpactCopy(
                    text = if (report.nativeAvailable) {
                        copyText(MemoryCopyKey.IMPACT_CLEAN_DIRECT)
                    } else {
                        copyText(MemoryCopyKey.IMPACT_CLEAN_UNAVAILABLE)
                    },
                    status = if (report.nativeAvailable) {
                        DetectorStatus.allClear()
                    } else {
                        DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                MemoryImpactCopy(
                    text = copyText(MemoryCopyKey.IMPACT_CLEAN_SCOPE),
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )
        }
    }
}
