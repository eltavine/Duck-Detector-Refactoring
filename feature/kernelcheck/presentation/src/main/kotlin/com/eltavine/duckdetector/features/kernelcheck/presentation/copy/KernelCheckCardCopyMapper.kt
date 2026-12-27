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

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckCvePatchState
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckReport
import com.eltavine.duckdetector.features.kernelcheck.domain.KernelCheckStage
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckCardCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckHeaderFact
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckHeaderFactCopy
import com.eltavine.duckdetector.features.kernelcheck.presentation.model.KernelCheckSectionsCopy

internal fun kcMessage(key: KernelCheckCopyKey, vararg args: TextArg): UiText =
    UiText.Message(key = key, args = args.toList())

internal fun kcPlural(key: KernelCheckCopyKey, count: Int, vararg args: TextArg): UiText =
    UiText.Plural(key = key, count = count.toLong(), args = args.toList())

internal fun kcCount(count: Int): TextArg = TextArg.Count(count.toLong())

internal fun kcRaw(value: String): TextArg = TextArg.Literal(value)

internal fun kcNested(text: UiText): TextArg = TextArg.Nested(text)

/** Builds the complete localizable copy of the Kernel Check card from typed report values only. */
class KernelCheckCardCopyMapper {
    private val rows = KernelCheckRowCopyMapper()
    private val methodRows = KernelCheckMethodRowCopyMapper()

    fun map(report: KernelCheckReport): KernelCheckCardCopy = KernelCheckCardCopy(
        title = kcMessage(KernelCheckCopyKey.TITLE),
        subtitle = buildSubtitle(report),
        verdict = buildVerdict(report),
        summary = buildSummary(report),
        headerFacts = buildHeaderFacts(report),
        identityRows = rows.identityRows(report),
        anomalyRows = rows.anomalyRows(report),
        behaviorRows = rows.behaviorRows(report),
        impactItems = buildImpactItems(report),
        methodRows = methodRows.methodRows(report),
        scanRows = methodRows.scanRows(report),
        sections = KernelCheckSectionsCopy(
            identity = kcMessage(KernelCheckCopyKey.SECTION_IDENTITY),
            anomalies = kcMessage(KernelCheckCopyKey.SECTION_ANOMALIES),
            behavior = kcMessage(KernelCheckCopyKey.SECTION_BEHAVIOR),
            impact = kcMessage(KernelCheckCopyKey.SECTION_IMPACT),
            methods = kcMessage(KernelCheckCopyKey.SECTION_METHODS),
            scan = kcMessage(KernelCheckCopyKey.SECTION_SCAN),
        ),
    )

    private fun buildSubtitle(report: KernelCheckReport): UiText = when (report.stage) {
        KernelCheckStage.LOADING -> kcMessage(KernelCheckCopyKey.SUBTITLE_LOADING)
        KernelCheckStage.FAILED -> kcMessage(KernelCheckCopyKey.SUBTITLE_FAILED)
        KernelCheckStage.READY -> kcPlural(
            KernelCheckCopyKey.SUBTITLE_READY,
            report.checkedKeywordCount,
            kcCount(report.checkedKeywordCount),
            kcCount(report.checkedCmdlineRuleCount),
            kcNested(
                kcMessage(
                    if (report.nativeAvailable) {
                        KernelCheckCopyKey.NATIVE_PROC
                    } else {
                        KernelCheckCopyKey.FALLBACK_FILE_READS
                    },
                ),
            ),
        )
    }

    private fun buildVerdict(report: KernelCheckReport): UiText = when (report.stage) {
        KernelCheckStage.LOADING -> kcMessage(KernelCheckCopyKey.VERDICT_LOADING)
        KernelCheckStage.FAILED -> kcMessage(KernelCheckCopyKey.VERDICT_FAILED)
        KernelCheckStage.READY -> when {
            report.hasHardIndicators -> kcPlural(
                KernelCheckCopyKey.VERDICT_HARD,
                report.hardFindingCount,
                kcCount(report.hardFindingCount),
            )

            report.hasReviewInfoIndicators -> kcMessage(KernelCheckCopyKey.VERDICT_REVIEW)
            report.hasInformationalCveState -> kcMessage(KernelCheckCopyKey.VERDICT_INFO_CVE)
            report.cvePatchState == KernelCheckCvePatchState.INCONCLUSIVE ->
                kcMessage(KernelCheckCopyKey.VERDICT_INCONCLUSIVE)

            !report.nativeAvailable -> kcMessage(KernelCheckCopyKey.VERDICT_REDUCED)
            else -> kcMessage(KernelCheckCopyKey.VERDICT_CLEAN)
        }
    }

    private fun buildSummary(report: KernelCheckReport): UiText = when (report.stage) {
        KernelCheckStage.LOADING -> kcMessage(KernelCheckCopyKey.SUMMARY_LOADING)
        KernelCheckStage.FAILED -> report.errorMessage?.let(UiText::Literal)
            ?: kcMessage(KernelCheckCopyKey.SUMMARY_FAILED)

        KernelCheckStage.READY -> when {
            report.hasCpuIdentityMismatch -> kcMessage(KernelCheckCopyKey.SUMMARY_CPU_MISMATCH)
            report.hasIdentityMismatch -> kcMessage(KernelCheckCopyKey.SUMMARY_IDENTITY_MISMATCH)
            report.hasHardIndicators -> kcMessage(KernelCheckCopyKey.SUMMARY_HARD)
            report.hasReviewInfoIndicators -> kcMessage(KernelCheckCopyKey.SUMMARY_REVIEW)
            report.hasInformationalCveState -> kcMessage(KernelCheckCopyKey.SUMMARY_INFO_CVE)
            report.cvePatchState == KernelCheckCvePatchState.INCONCLUSIVE ->
                kcMessage(KernelCheckCopyKey.SUMMARY_INCONCLUSIVE)

            !report.nativeAvailable -> kcMessage(KernelCheckCopyKey.SUMMARY_REDUCED)
            else -> kcMessage(KernelCheckCopyKey.SUMMARY_CLEAN)
        }
    }

    private fun buildHeaderFacts(report: KernelCheckReport): List<KernelCheckHeaderFactCopy> {
        return when (report.stage) {
            KernelCheckStage.LOADING -> placeholderFacts(
                kcMessage(KernelCheckCopyKey.STATE_PENDING),
                DetectorStatus.info(InfoKind.SUPPORT),
            )

            KernelCheckStage.FAILED -> placeholderFacts(
                kcMessage(KernelCheckCopyKey.STATE_ERROR),
                DetectorStatus.info(InfoKind.ERROR),
            )

            KernelCheckStage.READY -> listOf(
                headerFact(
                    KernelCheckHeaderFact.IDENTITY,
                    when {
                        report.identityFindingCount > 0 -> UiText.Literal(report.identityFindingCount.toString())
                        report.unameOutput.isBlank() && report.procVersion.isBlank() ->
                            kcMessage(KernelCheckCopyKey.STATE_NA)

                        else -> kcMessage(KernelCheckCopyKey.STATE_CLEAN)
                    },
                    when {
                        report.identityFindingCount > 0 -> DetectorStatus.danger()
                        report.unameOutput.isBlank() && report.procVersion.isBlank() ->
                            DetectorStatus.info(InfoKind.SUPPORT)

                        else -> DetectorStatus.allClear()
                    },
                ),
                headerFact(
                    KernelCheckHeaderFact.BOOT,
                    when {
                        report.bootFindingCount > 0 -> UiText.Literal(report.bootFindingCount.toString())
                        report.nativeAvailable || report.procCmdline.isNotBlank() ->
                            kcMessage(KernelCheckCopyKey.STATE_CLEAN)

                        else -> kcMessage(KernelCheckCopyKey.STATE_NA)
                    },
                    when {
                        report.bootFindingCount > 0 -> DetectorStatus.danger()
                        report.nativeAvailable || report.procCmdline.isNotBlank() -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                headerFact(
                    KernelCheckHeaderFact.BEHAVIOR,
                    when {
                        report.hasReviewInfoIndicators ->
                            UiText.Literal(report.reviewInfoFindingCount.toString())

                        report.hasInformationalCveState -> cveStateText(report.cvePatchState)
                        report.cvePatchState == KernelCheckCvePatchState.INCONCLUSIVE ->
                            kcMessage(KernelCheckCopyKey.STATE_INCONCLUSIVE)

                        report.nativeAvailable -> kcMessage(KernelCheckCopyKey.STATE_OK)
                        else -> kcMessage(KernelCheckCopyKey.STATE_PARTIAL)
                    },
                    when {
                        report.hasReviewInfoIndicators -> DetectorStatus.warning()
                        report.hasInformationalCveState -> DetectorStatus.info(InfoKind.SUPPORT)
                        report.cvePatchState == KernelCheckCvePatchState.INCONCLUSIVE ->
                            DetectorStatus.info(InfoKind.SUPPORT)

                        report.nativeAvailable -> DetectorStatus.allClear()
                        else -> DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
                headerFact(
                    KernelCheckHeaderFact.NATIVE,
                    if (report.nativeAvailable) {
                        kcMessage(KernelCheckCopyKey.STATE_LOADED)
                    } else {
                        kcMessage(KernelCheckCopyKey.STATE_NA)
                    },
                    if (report.nativeAvailable) {
                        DetectorStatus.allClear()
                    } else {
                        DetectorStatus.info(InfoKind.SUPPORT)
                    },
                ),
            )
        }
    }

    private fun placeholderFacts(
        value: UiText,
        status: DetectorStatus,
    ): List<KernelCheckHeaderFactCopy> = KernelCheckHeaderFact.entries.map { fact ->
        headerFact(fact, value, status)
    }

    private fun headerFact(
        fact: KernelCheckHeaderFact,
        value: UiText,
        status: DetectorStatus,
    ): KernelCheckHeaderFactCopy = KernelCheckHeaderFactCopy(
        fact = fact,
        label = headerFactLabel(fact),
        value = value,
        status = status,
    )
}

internal fun headerFactLabel(fact: KernelCheckHeaderFact): UiText = kcMessage(
    when (fact) {
        KernelCheckHeaderFact.IDENTITY -> KernelCheckCopyKey.HEADER_IDENTITY
        KernelCheckHeaderFact.BOOT -> KernelCheckCopyKey.HEADER_BOOT
        KernelCheckHeaderFact.BEHAVIOR -> KernelCheckCopyKey.HEADER_BEHAVIOR
        KernelCheckHeaderFact.NATIVE -> KernelCheckCopyKey.HEADER_NATIVE
    },
)

internal fun cveStateText(state: KernelCheckCvePatchState): UiText = kcMessage(
    when (state) {
        KernelCheckCvePatchState.UNPATCHED -> KernelCheckCopyKey.STATE_UNPATCHED
        KernelCheckCvePatchState.PARTIALLY_PATCHED -> KernelCheckCopyKey.STATE_PARTIALLY_PATCHED
        KernelCheckCvePatchState.PATCHED -> KernelCheckCopyKey.STATE_PATCHED
        KernelCheckCvePatchState.INCONCLUSIVE -> KernelCheckCopyKey.STATE_INCONCLUSIVE
    },
)
