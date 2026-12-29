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

package com.eltavine.duckdetector.features.memory.presentation

import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.memory.domain.MemoryFinding
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSection
import com.eltavine.duckdetector.features.memory.domain.MemoryFindingSeverity
import com.eltavine.duckdetector.features.memory.domain.MemoryMethod
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodOutcome
import com.eltavine.duckdetector.features.memory.domain.MemoryMethodResult
import com.eltavine.duckdetector.features.memory.domain.MemoryReport
import com.eltavine.duckdetector.features.memory.domain.MemoryStage
import com.eltavine.duckdetector.features.memory.domain.toDetectorStatus
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCardCopyMapper
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryCardModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryDetailRowModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryHeaderFact
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryHeaderFactModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryImpactItemModel
import com.eltavine.duckdetector.features.memory.presentation.model.MemoryRowIcon

class MemoryCardModelMapper {

    fun map(report: MemoryReport): MemoryCardModel {
        return MemoryCardModel(
            title = "Memory",
            subtitle = buildSubtitle(report),
            status = report.toDetectorStatus(),
            verdict = buildVerdict(report),
            summary = buildSummary(report),
            headerFacts = buildHeaderFacts(report),
            hookRows = buildSectionRows(report, setOf(MemoryFindingSection.HOOK), "Function hooks"),
            mappingRows = buildSectionRows(
                report,
                setOf(MemoryFindingSection.MAPS, MemoryFindingSection.FD),
                "Mappings"
            ),
            loaderRows = buildSectionRows(
                report,
                setOf(
                    MemoryFindingSection.SIGNAL,
                    MemoryFindingSection.VDSO,
                    MemoryFindingSection.LINKER
                ),
                "Loader visibility"
            ),
            impactItems = buildImpactItems(report),
            methodRows = buildMethodRows(report),
            scanRows = buildScanRows(report),
            integrityOverview = buildIntegrityOverview(report),
            copy = MemoryCardCopyMapper().map(report),
        )
    }

    private fun buildSubtitle(report: MemoryReport): String {
        return when (report.stage) {
            MemoryStage.LOADING -> "function entry + ELF .text CRC + ARM64 jump scan + maps/smaps + fd + signal + linker"
            MemoryStage.FAILED -> "local native probe failed"
            MemoryStage.READY -> "8 native detector families · current-process memory only"
        }
    }

    private fun buildVerdict(report: MemoryReport): String {
        return when (report.stage) {
            MemoryStage.LOADING -> "Scanning runtime memory"
            MemoryStage.FAILED -> "Memory scan failed"
            MemoryStage.READY -> when {
                report.dangerFindingCount > 0 -> "${report.dangerFindingCount} high-risk memory signal(s)"
                report.reviewFindingCount > 0 -> "Runtime memory needs review"
                !report.nativeAvailable || report.methods.any { it.outcome == MemoryMethodOutcome.SUPPORT } -> "Memory scan has reduced native coverage"
                else -> "No hook-like memory signals"
            }
        }
    }

    private fun buildSummary(report: MemoryReport): String {
        return when (report.stage) {
            MemoryStage.LOADING ->
                "This detector checks symbol resolution, function entry bytes, executable mappings, suspicious memfd or deleted libraries, signal handlers, and loader visibility."

            MemoryStage.FAILED ->
                report.errorMessage
                    ?: "Memory detection failed before native evidence could be assembled."

            MemoryStage.READY -> when {
                report.dangerFindingCount > 0 ->
                    "High-risk findings point to hook-like code redirection, suspicious executable mappings, or loader-visible runtime artifacts."

                report.reviewFindingCount > 0 ->
                    "The current process memory stayed mostly clean, but there are still runtime indicators that deserve review."

                !report.nativeAvailable || report.methods.any { it.outcome == MemoryMethodOutcome.SUPPORT } ->
                    "Some native memory observations were unavailable or inconclusive, so the absence of high-risk findings is not a complete negative."

                else ->
                    "No hook-style prologue changes, suspicious executable memfd paths, or loader visibility mismatches surfaced."
            }
        }
    }

    private fun buildHeaderFacts(report: MemoryReport): List<MemoryHeaderFactModel> {
        return when (report.stage) {
            MemoryStage.LOADING -> placeholderFacts(
                "Pending",
                DetectorStatus.info(InfoKind.SUPPORT)
            )

            MemoryStage.FAILED -> placeholderFacts("Error", DetectorStatus.info(InfoKind.ERROR))
            MemoryStage.READY -> listOf(
                MemoryHeaderFactModel(
                    fact = MemoryHeaderFact.CRITICAL,
                    value = when {
                        report.dangerFindingCount > 0 -> report.dangerFindingCount.toString()
                        report.nativeAvailable -> "Clean"
                        else -> "N/A"
                    },
                    status = when {
                        report.dangerFindingCount > 0 -> DetectorStatus.danger()
                        report.nativeAvailable -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                MemoryHeaderFactModel(
                    fact = MemoryHeaderFact.REVIEW,
                    value = when {
                        report.reviewFindingCount > 0 -> report.reviewFindingCount.toString()
                        report.nativeAvailable -> "Clean"
                        else -> "N/A"
                    },
                    status = when {
                        report.reviewFindingCount > 0 -> DetectorStatus.warning()
                        report.nativeAvailable -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                MemoryHeaderFactModel(
                    fact = MemoryHeaderFact.HOOKS,
                    value = when {
                        report.hookFindingCount > 0 -> report.hookFindingCount.toString()
                        report.modifiedFunctionCount > 0 -> report.modifiedFunctionCount.toString()
                        !report.nativeAvailable -> "N/A"
                        else -> "Clean"
                    },
                    status = when {
                        report.hookFindingCount > 0 -> DetectorStatus.danger()
                        report.modifiedFunctionCount > 0 -> DetectorStatus.warning()
                        !report.nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
                MemoryHeaderFactModel(
                    fact = MemoryHeaderFact.RUNTIME,
                    value = when {
                        report.mappingFindingCount + report.loaderFindingCount > 0 ->
                            (report.mappingFindingCount + report.loaderFindingCount).toString()

                        !report.nativeAvailable -> "N/A"
                        else -> "Clean"
                    },
                    status = when {
                        report.mappingFindingCount + report.loaderFindingCount > 0 -> report.toDetectorStatus()
                        !report.nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
            )
        }
    }

    private fun buildSectionRows(
        report: MemoryReport,
        sections: Set<MemoryFindingSection>,
        fallbackLabel: String,
    ): List<MemoryDetailRowModel> {
        return when (report.stage) {
            MemoryStage.LOADING -> placeholderRows(
                listOf(fallbackLabel),
                DetectorStatus.info(InfoKind.SUPPORT),
                "Pending"
            )

            MemoryStage.FAILED -> placeholderRows(
                listOf(fallbackLabel),
                DetectorStatus.info(InfoKind.ERROR),
                "Error"
            )

            MemoryStage.READY -> {
                val rows = report.findings
                    .filter { it.section in sections }
                    .map(::findingRow)
                if (rows.isNotEmpty()) {
                    rows
                } else {
                    listOf(
                        MemoryDetailRowModel(
                            label = fallbackLabel,
                            value = if (report.nativeAvailable) "Clean" else "Unavailable",
                            status = if (report.nativeAvailable) {
                                DetectorStatus.allClear()
                            } else {
                                DetectorStatus.info(InfoKind.SUPPORT)
                            },
                            detail = if (report.nativeAvailable) {
                                "No suspicious evidence surfaced in this memory slice."
                            } else {
                                "Native memory evidence was unavailable, so this slice could not be verified."
                            },
                        ),
                    )
                }
            }
        }
    }

    private fun buildImpactItems(report: MemoryReport): List<MemoryImpactItemModel> {
        return when (report.stage) {
            MemoryStage.LOADING -> listOf(
                MemoryImpactItemModel(
                    text = "Gathering local runtime memory evidence.",
                    status = DetectorStatus.info(InfoKind.SUPPORT),
                ),
            )

            MemoryStage.FAILED -> listOf(
                MemoryImpactItemModel(
                    text = report.errorMessage ?: "Memory scan failed.",
                    status = DetectorStatus.info(InfoKind.ERROR),
                ),
            )

            MemoryStage.READY -> when {
                report.dangerFindingCount > 0 -> listOf(
                    MemoryImpactItemModel(
                        text = "Hook-like entry changes, deleted executable loaders, or anonymous signal handlers are stronger runtime tampering signals than filesystem-only artifacts.",
                        status = DetectorStatus.danger(),
                    ),
                    MemoryImpactItemModel(
                        text = "This card only sees the current app process, so it should be read together with mount, SU, kernel, and TEE evidence.",
                        status = DetectorStatus.warning(),
                    ),
                )

                report.reviewFindingCount > 0 -> listOf(
                    MemoryImpactItemModel(
                        text = "The findings here are weaker than a direct hook or deleted loader hit, but they still mean the runtime view is not fully boring.",
                        status = DetectorStatus.warning(),
                    ),
                    MemoryImpactItemModel(
                        text = "Review findings often come from mapping hygiene, loader visibility, or vDSO consistency rather than a direct redirection primitive.",
                        status = DetectorStatus.info(InfoKind.SUPPORT),
                    ),
                )

                else -> listOf(
                    if (report.nativeAvailable) {
                        MemoryImpactItemModel(
                            text = "The current process did not expose branch-heavy function entries, suspicious executable memfd paths, or loader visibility mismatches.",
                            status = DetectorStatus.allClear(),
                        )
                    } else {
                        MemoryImpactItemModel(
                            text = "Native memory evidence was unavailable, so this support-only result should not be treated as clean.",
                            status = DetectorStatus.info(InfoKind.SUPPORT),
                        )
                    },
                    MemoryImpactItemModel(
                        text = "A clean memory slice reduces confidence in in-process runtime hooking only when the native probe ran successfully.",
                        status = DetectorStatus.info(InfoKind.SUPPORT),
                    ),
                )
            }
        }
    }

    private fun buildMethodRows(report: MemoryReport): List<MemoryDetailRowModel> {
        return when (report.stage) {
            MemoryStage.LOADING -> placeholderMethodRows(DetectorStatus.info(InfoKind.SUPPORT), "Pending")

            MemoryStage.FAILED -> placeholderMethodRows(DetectorStatus.info(InfoKind.ERROR), "Error")

            MemoryStage.READY -> report.methods.map { method ->
                MemoryDetailRowModel(
                    label = method.label,
                    value = method.summary,
                    status = methodStatus(method),
                    detail = method.detail,
                    icon = method.method.rowIcon(),
                )
            }
        }
    }

    private fun findingRow(finding: MemoryFinding): MemoryDetailRowModel {
        return MemoryDetailRowModel(
            label = finding.label,
            value = finding.severity.label,
            status = when (finding.severity) {
                MemoryFindingSeverity.CRITICAL,
                MemoryFindingSeverity.HIGH -> DetectorStatus.danger()

                MemoryFindingSeverity.MEDIUM -> DetectorStatus.warning()
                MemoryFindingSeverity.LOW -> DetectorStatus.info(InfoKind.SUPPORT)
            },
            detail = finding.detail,
            detailMonospace = finding.detailMonospace,
            icon = finding.section.rowIcon(),
        )
    }

    private fun placeholderMethodRows(
        status: DetectorStatus,
        value: String,
    ): List<MemoryDetailRowModel> {
        return MemoryMethod.entries.map { method ->
            MemoryDetailRowModel(
                label = method.label,
                value = value,
                status = status,
                icon = method.rowIcon(),
            )
        }
    }

    private fun MemoryFindingSection.rowIcon(): MemoryRowIcon? = when (this) {
        MemoryFindingSection.VDSO -> MemoryRowIcon.VDSO
        MemoryFindingSection.SIGNAL -> MemoryRowIcon.SIGNAL_HANDLER
        else -> null
    }

    private fun MemoryMethod.rowIcon(): MemoryRowIcon? = when (this) {
        MemoryMethod.SIGNAL_HANDLERS -> MemoryRowIcon.SIGNAL_HANDLER
        MemoryMethod.ELF_TEXT_CRC -> MemoryRowIcon.CODE_INTEGRITY
        MemoryMethod.CROSS_SEGMENT_JUMPS -> MemoryRowIcon.TRAMPOLINE_JUMP
        else -> null
    }

    private fun placeholderFacts(
        value: String,
        status: DetectorStatus,
    ): List<MemoryHeaderFactModel> {
        return listOf(
            MemoryHeaderFactModel(MemoryHeaderFact.CRITICAL, value, status),
            MemoryHeaderFactModel(MemoryHeaderFact.REVIEW, value, status),
            MemoryHeaderFactModel(MemoryHeaderFact.HOOKS, value, status),
            MemoryHeaderFactModel(MemoryHeaderFact.RUNTIME, value, status),
        )
    }

    private fun methodStatus(method: MemoryMethodResult): DetectorStatus {
        return when (method.outcome) {
            MemoryMethodOutcome.CLEAN -> DetectorStatus.allClear()
            MemoryMethodOutcome.REVIEW -> DetectorStatus.warning()
            MemoryMethodOutcome.DETECTED -> DetectorStatus.danger()
            MemoryMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
        }
    }

}
