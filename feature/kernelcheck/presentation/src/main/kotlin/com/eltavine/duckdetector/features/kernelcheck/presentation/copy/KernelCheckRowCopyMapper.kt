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

package com.eltavine.duckdetector.features.kernelcheck.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFinding
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckFindingKind
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckReport
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckStage
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelIdentityField
import com.eltavine.duckdetector.features.kernelcheck.presentation.cvePatchStatus
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckDetailRowCopy

/** Maps identity, anomaly and behavior rows of the Kernel Check card into typed copy. */
internal class KernelCheckRowCopyMapper {
    fun identityRows(report: KernelCheckReport): List<KernelCheckDetailRowCopy> =
        when (report.stage) {
            KernelCheckStage.LOADING -> placeholderRows(
                labels = listOf("uname -a", "/proc/version", "/proc/cmdline").map(UiText::Literal),
                status = DetectorStatus.info(InfoKind.SUPPORT),
                value = kcMessage(KernelCheckCopyKey.STATE_PENDING),
                monospace = true,
            )

            KernelCheckStage.FAILED -> placeholderRows(
                labels = listOf("uname -a", "/proc/version", "/proc/cmdline").map(UiText::Literal),
                status = DetectorStatus.info(InfoKind.ERROR),
                value = kcMessage(KernelCheckCopyKey.STATE_ERROR),
                monospace = true,
            )

            KernelCheckStage.READY -> listOf(
                identityRow("uname -a", report.unameOutput),
                identityRow("/proc/version", report.procVersion),
                identityRow("/proc/cmdline", report.procCmdline),
            ) + identitySourceRows(report)
        }

    private fun identitySourceRows(report: KernelCheckReport): List<KernelCheckDetailRowCopy> =
        KernelIdentityField.entries.mapNotNull { field ->
            val fieldReads = report.identityReads.filter { it.field == field }
            if (fieldReads.isEmpty()) {
                return@mapNotNull null
            }
            val distinctValues = fieldReads.map { it.value }.distinct()
            KernelCheckDetailRowCopy(
                label = kcMessage(
                    KernelCheckCopyKey.IDENTITY_SOURCE_LABEL,
                    kcNested(fieldLabel(field)),
                ),
                value = when {
                    distinctValues.size > 1 -> kcMessage(KernelCheckCopyKey.STATE_DIVERGENT)
                    fieldReads.size > 1 -> kcPlural(
                        KernelCheckCopyKey.IDENTITY_CONSISTENT,
                        fieldReads.size,
                        kcCount(fieldReads.size),
                    )

                    else -> kcMessage(KernelCheckCopyKey.STATE_SINGLE_SOURCE)
                },
                status = when {
                    distinctValues.size > 1 -> DetectorStatus.danger()
                    fieldReads.size > 1 -> DetectorStatus.allClear()
                    else -> DetectorStatus.info(InfoKind.SUPPORT)
                },
                detail = listOf(
                    UiText.Literal(
                        fieldReads.joinToString(separator = "\n") { read ->
                            "${read.label} = ${read.value}"
                        },
                    ),
                ),
                detailMonospace = true,
            )
        }

    private fun identityRow(label: String, value: String): KernelCheckDetailRowCopy =
        KernelCheckDetailRowCopy(
            label = UiText.Literal(label),
            value = kcMessage(
                if (value.isNotBlank()) {
                    KernelCheckCopyKey.STATE_CAPTURED
                } else {
                    KernelCheckCopyKey.STATE_UNAVAILABLE
                },
            ),
            status = if (value.isNotBlank()) {
                DetectorStatus.allClear()
            } else {
                DetectorStatus.info(InfoKind.SUPPORT)
            },
            detail = if (value.isNotBlank()) {
                listOf(UiText.Literal(value))
            } else {
                listOf(kcMessage(KernelCheckCopyKey.IDENTITY_NO_DATA, kcRaw(label)))
            },
            detailMonospace = true,
        )

    fun anomalyRows(report: KernelCheckReport): List<KernelCheckDetailRowCopy> =
        when (report.stage) {
            KernelCheckStage.LOADING -> placeholderRows(
                labels = listOf(
                    kcMessage(KernelCheckCopyKey.LABEL_KERNEL_NAMING),
                    kcMessage(KernelCheckCopyKey.LABEL_BOOT_PARAMETERS),
                ),
                status = DetectorStatus.info(InfoKind.SUPPORT),
                value = kcMessage(KernelCheckCopyKey.STATE_PENDING),
            )

            KernelCheckStage.FAILED -> placeholderRows(
                labels = listOf(
                    kcMessage(KernelCheckCopyKey.LABEL_KERNEL_NAMING),
                    kcMessage(KernelCheckCopyKey.LABEL_BOOT_PARAMETERS),
                ),
                status = DetectorStatus.info(InfoKind.ERROR),
                value = kcMessage(KernelCheckCopyKey.STATE_ERROR),
            )

            KernelCheckStage.READY -> if (report.dangerFindings.isEmpty()) {
                listOf(
                    KernelCheckDetailRowCopy(
                        label = kcMessage(KernelCheckCopyKey.LABEL_ANOMALIES),
                        value = kcMessage(
                            if (report.nativeAvailable) {
                                KernelCheckCopyKey.STATE_CLEAN
                            } else {
                                KernelCheckCopyKey.STATE_LIMITED
                            },
                        ),
                        status = if (report.nativeAvailable) {
                            DetectorStatus.allClear()
                        } else {
                            DetectorStatus.info(InfoKind.SUPPORT)
                        },
                        detail = listOf(
                            kcMessage(
                                if (report.nativeAvailable) {
                                    KernelCheckCopyKey.ANOMALIES_NONE_NATIVE
                                } else {
                                    KernelCheckCopyKey.ANOMALIES_NONE_FALLBACK
                                },
                            ),
                        ),
                    ),
                )
            } else {
                report.dangerFindings.map(::findingRowDanger)
            }
        }

    private fun findingRowDanger(finding: KernelCheckFinding): KernelCheckDetailRowCopy =
        KernelCheckDetailRowCopy(
            label = findingLabelCopy(finding),
            value = findingValueCopy(finding),
            status = DetectorStatus.danger(),
            detail = findingDetailLines(finding),
            detailMonospace = true,
        )

    fun behaviorRows(report: KernelCheckReport): List<KernelCheckDetailRowCopy> =
        when (report.stage) {
            KernelCheckStage.LOADING -> placeholderRows(
                labels = listOf(
                    kcMessage(KernelCheckCopyKey.LABEL_CVE_PATCH_STATE),
                    UiText.Literal("kptr_restrict"),
                ),
                status = DetectorStatus.info(InfoKind.SUPPORT),
                value = kcMessage(KernelCheckCopyKey.STATE_PENDING),
            )

            KernelCheckStage.FAILED -> placeholderRows(
                labels = listOf(
                    kcMessage(KernelCheckCopyKey.LABEL_CVE_PATCH_STATE),
                    UiText.Literal("kptr_restrict"),
                ),
                status = DetectorStatus.info(InfoKind.ERROR),
                value = kcMessage(KernelCheckCopyKey.STATE_ERROR),
            )

            KernelCheckStage.READY -> listOf(cvePatchRow(report), kptrRow(report))
        }

    private fun cvePatchRow(report: KernelCheckReport): KernelCheckDetailRowCopy =
        KernelCheckDetailRowCopy(
            label = UiText.Literal("CVE-2024-43093"),
            value = cveStateText(report.cvePatchState),
            status = cvePatchStatus(report.cvePatchState),
            detail = listOf(
                report.cveDetailCopy?.let(::cveDetailText)
                    ?: report.cvePatchDetail?.let(UiText::Literal)
                    ?: cveDefaultDetailText(report.cvePatchState),
            ),
        )

    private fun kptrRow(report: KernelCheckReport): KernelCheckDetailRowCopy = when {
        report.kptrExposed -> {
            val finding = report.infoFindings.firstOrNull { it.kind == KernelCheckFindingKind.KPTR_EXPOSED }
            KernelCheckDetailRowCopy(
                label = UiText.Literal("kptr_restrict"),
                value = kcMessage(KernelCheckCopyKey.STATE_EXPOSED),
                status = DetectorStatus.warning(),
                detail = finding?.let(::findingDetailLines).orEmpty()
                    .ifEmpty { listOf(kcMessage(KernelCheckCopyKey.DETAIL_KPTR_DISABLED)) },
            )
        }

        report.nativeAvailable -> KernelCheckDetailRowCopy(
            label = UiText.Literal("kptr_restrict"),
            value = kcMessage(KernelCheckCopyKey.STATE_PROTECTED),
            status = DetectorStatus.allClear(),
            detail = listOf(kcMessage(KernelCheckCopyKey.DETAIL_KPTR_HIDDEN)),
        )

        else -> KernelCheckDetailRowCopy(
            label = UiText.Literal("kptr_restrict"),
            value = kcMessage(KernelCheckCopyKey.STATE_UNAVAILABLE),
            status = DetectorStatus.info(InfoKind.SUPPORT),
            detail = listOf(kcMessage(KernelCheckCopyKey.DETAIL_KPTR_UNVERIFIED)),
        )
    }

    private fun placeholderRows(
        labels: List<UiText>,
        status: DetectorStatus,
        value: UiText,
        monospace: Boolean = false,
    ): List<KernelCheckDetailRowCopy> = labels.map { label ->
        KernelCheckDetailRowCopy(
            label = label,
            value = value,
            status = status,
            detailMonospace = monospace,
        )
    }
}
