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
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethod
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodDetailCopy
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodResult
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckMethodSummaryCopy
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckReport
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckStage
import com.eltavine.duckdetector.features.kernelcheck.presentation.cvePatchStatus
import com.eltavine.duckdetector.features.kernelcheck.presentation.methodStatus
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckDetailRowCopy

/** Maps detection-method and scan-summary rows of the Kernel Check card into typed copy. */
internal class KernelCheckMethodRowCopyMapper {
    fun methodRows(report: KernelCheckReport): List<KernelCheckDetailRowCopy> =
        when (report.stage) {
            KernelCheckStage.LOADING -> placeholderMethodRows(
                status = DetectorStatus.info(InfoKind.SUPPORT),
                value = kcMessage(KernelCheckCopyKey.STATE_PENDING),
            )

            KernelCheckStage.FAILED -> placeholderMethodRows(
                status = DetectorStatus.info(InfoKind.ERROR),
                value = kcMessage(KernelCheckCopyKey.STATE_FAILED),
            )

            KernelCheckStage.READY -> report.methods.map { result ->
                KernelCheckDetailRowCopy(
                    label = methodLabelCopy(result.method),
                    value = methodSummaryCopy(result),
                    status = methodStatus(result),
                    detail = methodDetailCopy(result),
                    detailMonospace = true,
                )
            }
        }

    private fun placeholderMethodRows(
        status: DetectorStatus,
        value: UiText,
    ): List<KernelCheckDetailRowCopy> = KernelCheckMethod.entries.map { method ->
        KernelCheckDetailRowCopy(
            label = methodLabelCopy(method),
            value = value,
            status = status,
        )
    }

    private fun methodLabelCopy(method: KernelCheckMethod): UiText = kcMessage(
        when (method) {
            KernelCheckMethod.EMOJI_SCAN -> KernelCheckCopyKey.METHOD_EMOJI_SCAN
            KernelCheckMethod.CHINESE_SCAN -> KernelCheckCopyKey.METHOD_CHINESE_SCAN
            KernelCheckMethod.SCRIPT_SCAN -> KernelCheckCopyKey.METHOD_SCRIPT_SCAN
            KernelCheckMethod.TELEGRAM_SCAN -> KernelCheckCopyKey.METHOD_TELEGRAM_SCAN
            KernelCheckMethod.MENTION_SCAN -> KernelCheckCopyKey.METHOD_MENTION_SCAN
            KernelCheckMethod.CUSTOM_KERNEL -> KernelCheckCopyKey.METHOD_CUSTOM_KERNEL
            KernelCheckMethod.KERNEL_VERSION_CHECK -> KernelCheckCopyKey.METHOD_KERNEL_VERSION_CHECK
            KernelCheckMethod.IDENTITY_CONSISTENCY -> KernelCheckCopyKey.METHOD_IDENTITY_CONSISTENCY
            KernelCheckMethod.ARM64_CPU_IDENTITY -> KernelCheckCopyKey.METHOD_ARM64_CPU_IDENTITY
            KernelCheckMethod.CMDLINE_CHECK -> KernelCheckCopyKey.METHOD_CMDLINE_CHECK
            KernelCheckMethod.CVE_PATCH_CHECK -> KernelCheckCopyKey.METHOD_CVE_PATCH_CHECK
            KernelCheckMethod.KPTR_RESTRICT -> KernelCheckCopyKey.METHOD_KPTR_RESTRICT
            KernelCheckMethod.NATIVE_LIBRARY -> KernelCheckCopyKey.METHOD_NATIVE_LIBRARY
        },
    )

    private fun methodSummaryCopy(result: KernelCheckMethodResult): UiText {
        val copy: KernelCheckMethodSummaryCopy = result.copy?.summary
            ?: return UiText.Literal(result.summary)
        return when (copy) {
            KernelCheckMethodSummaryCopy.Clean -> kcMessage(KernelCheckCopyKey.STATE_CLEAN)
            KernelCheckMethodSummaryCopy.Normal -> kcMessage(KernelCheckCopyKey.STATE_NORMAL)
            KernelCheckMethodSummaryCopy.Ok -> kcMessage(KernelCheckCopyKey.STATE_OK)
            KernelCheckMethodSummaryCopy.Loaded -> kcMessage(KernelCheckCopyKey.STATE_LOADED)
            KernelCheckMethodSummaryCopy.Unavailable -> kcMessage(KernelCheckCopyKey.STATE_UNAVAILABLE)
            KernelCheckMethodSummaryCopy.Exposed -> kcMessage(KernelCheckCopyKey.STATE_EXPOSED)
            KernelCheckMethodSummaryCopy.UnsupportedAbi -> kcMessage(KernelCheckCopyKey.METHOD_UNSUPPORTED_ABI)
            KernelCheckMethodSummaryCopy.AffinityUnavailable ->
                kcMessage(KernelCheckCopyKey.METHOD_AFFINITY_UNAVAILABLE)

            KernelCheckMethodSummaryCopy.CpuidEmulationUnavailable ->
                kcMessage(KernelCheckCopyKey.METHOD_CPUID_UNAVAILABLE)

            is KernelCheckMethodSummaryCopy.ReadsAgree -> kcPlural(
                KernelCheckCopyKey.READS_AGREE,
                copy.count,
                kcCount(copy.count),
            )

            is KernelCheckMethodSummaryCopy.CpuAgree -> kcPlural(
                KernelCheckCopyKey.CPU_AGREE,
                copy.count,
                kcCount(copy.count),
            )

            is KernelCheckMethodSummaryCopy.CpuMismatch -> kcPlural(
                KernelCheckCopyKey.ARM64_MISMATCH_VALUE,
                copy.count,
                kcCount(copy.count),
            )

            is KernelCheckMethodSummaryCopy.CpuPartial -> kcMessage(
                KernelCheckCopyKey.CPU_PARTIAL,
                kcCount(copy.comparable),
                kcCount(copy.total),
            )

            is KernelCheckMethodSummaryCopy.IdentityDiverged ->
                identityDivergedValueCopy(copy.fields, result.summary)

            is KernelCheckMethodSummaryCopy.Hits -> kcPlural(
                KernelCheckCopyKey.CMDLINE_HITS_VALUE,
                copy.count,
                kcCount(copy.count),
            )

            is KernelCheckMethodSummaryCopy.CveState -> cveStateText(copy.state)
        }
    }

    private fun methodDetailCopy(result: KernelCheckMethodResult): List<UiText> {
        val copy: KernelCheckMethodDetailCopy = result.copy?.detail
            ?: return result.detail?.let { listOf(UiText.Literal(it)) }.orEmpty()
        return when (copy) {
            is KernelCheckMethodDetailCopy.FindingTemplate -> findingDetailLines(copy.finding)
                .ifEmpty { result.detail?.let { listOf(UiText.Literal(it)) }.orEmpty() }

            is KernelCheckMethodDetailCopy.CveDetail -> listOf(cveDetailText(copy.detail))
            KernelCheckMethodDetailCopy.NoIdentityPair ->
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_NO_IDENTITY_PAIR))

            KernelCheckMethodDetailCopy.Arm64UnsupportedAbi ->
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_ARM64_UNSUPPORTED_ABI))

            KernelCheckMethodDetailCopy.Arm64AffinityUnavailable ->
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_ARM64_AFFINITY_UNAVAILABLE))

            is KernelCheckMethodDetailCopy.Arm64CpuidUnavailable -> {
                val base = kcMessage(KernelCheckCopyKey.DETAIL_ARM64_CPUID_UNAVAILABLE)
                val tail = copy.rawTail
                when {
                    copy.observations.isNotEmpty() ->
                        listOf(base) + copy.observations.map(::cpuObservationCopy)

                    tail.isNullOrBlank() -> listOf(base)
                    else -> listOf(
                        kcMessage(
                            KernelCheckCopyKey.CPU_RAW_TAIL,
                            kcNested(base),
                            kcRaw(tail),
                        ),
                    )
                }
            }

            is KernelCheckMethodDetailCopy.Arm64CpuObservations ->
                copy.observations.map(::cpuObservationCopy)

            KernelCheckMethodDetailCopy.Arm64NoComparableCpu ->
                listOf(kcMessage(KernelCheckCopyKey.DETAIL_ARM64_NO_COMPARABLE_CPU))
        }
    }

    fun scanRows(report: KernelCheckReport): List<KernelCheckDetailRowCopy> =
        when (report.stage) {
            KernelCheckStage.LOADING -> placeholderRows(
                labels = scanLabels(),
                status = DetectorStatus.info(InfoKind.SUPPORT),
                value = kcMessage(KernelCheckCopyKey.STATE_PENDING),
            )

            KernelCheckStage.FAILED -> placeholderRows(
                labels = scanLabels(),
                status = DetectorStatus.info(InfoKind.ERROR),
                value = kcMessage(KernelCheckCopyKey.STATE_ERROR),
            )

            KernelCheckStage.READY -> listOf(
                scanRow(
                    KernelCheckCopyKey.LABEL_KEYWORD_FAMILIES_CHECKED,
                    report.checkedKeywordCount.toString(),
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
                scanRow(
                    KernelCheckCopyKey.LABEL_CMDLINE_RULES_CHECKED,
                    report.checkedCmdlineRuleCount.toString(),
                    DetectorStatus.info(InfoKind.SUPPORT),
                ),
                scanRow(
                    KernelCheckCopyKey.LABEL_HARD_FINDINGS,
                    report.hardFindingCount.toString(),
                    when {
                        report.hardFindingCount > 0 -> DetectorStatus.danger()
                        report.nativeAvailable -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                scanRow(
                    KernelCheckCopyKey.LABEL_INFO_FINDINGS,
                    report.infoFindingCount.toString(),
                    when {
                        report.hasReviewInfoIndicators -> DetectorStatus.warning()
                        report.infoFindingCount > 0 -> DetectorStatus.info(InfoKind.SUPPORT)
                        !report.nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
                KernelCheckDetailRowCopy(
                    label = kcMessage(KernelCheckCopyKey.LABEL_CVE_PATCH_STATE),
                    value = cveStateText(report.cvePatchState),
                    status = cvePatchStatus(report.cvePatchState),
                ),
                scanRow(
                    KernelCheckCopyKey.LABEL_IDENTITY_SOURCES,
                    identitySourceCount(report).toString(),
                    if (identitySourceCount(report) > 0) {
                        DetectorStatus.allClear()
                    } else {
                        DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                KernelCheckDetailRowCopy(
                    label = kcMessage(KernelCheckCopyKey.LABEL_NATIVE_LIBRARY),
                    value = kcMessage(
                        if (report.nativeAvailable) {
                            KernelCheckCopyKey.STATE_LOADED
                        } else {
                            KernelCheckCopyKey.STATE_UNAVAILABLE
                        },
                    ),
                    status = if (report.nativeAvailable) {
                        DetectorStatus.allClear()
                    } else {
                        DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
            )
        }

    private fun scanLabels(): List<UiText> = listOf(
        kcMessage(KernelCheckCopyKey.LABEL_KEYWORD_FAMILIES_CHECKED),
        kcMessage(KernelCheckCopyKey.LABEL_CMDLINE_RULES_CHECKED),
        kcMessage(KernelCheckCopyKey.LABEL_HARD_FINDINGS),
        kcMessage(KernelCheckCopyKey.LABEL_INFO_FINDINGS),
        kcMessage(KernelCheckCopyKey.LABEL_CVE_PATCH_STATE),
        kcMessage(KernelCheckCopyKey.LABEL_IDENTITY_SOURCES),
        kcMessage(KernelCheckCopyKey.LABEL_NATIVE_LIBRARY),
    )

    private fun scanRow(
        label: KernelCheckCopyKey,
        value: String,
        status: DetectorStatus,
    ): KernelCheckDetailRowCopy = KernelCheckDetailRowCopy(
        label = kcMessage(label),
        value = UiText.Literal(value),
        status = status,
    )

    private fun placeholderRows(
        labels: List<UiText>,
        status: DetectorStatus,
        value: UiText,
    ): List<KernelCheckDetailRowCopy> = labels.map { label ->
        KernelCheckDetailRowCopy(
            label = label,
            value = value,
            status = status,
        )
    }

    private fun identitySourceCount(report: KernelCheckReport): Int =
        listOf(report.unameOutput, report.procVersion).count { it.isNotBlank() }
}
