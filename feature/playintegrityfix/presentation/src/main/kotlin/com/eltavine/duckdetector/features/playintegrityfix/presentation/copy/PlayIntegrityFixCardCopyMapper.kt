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

package com.eltavine.duckdetector.features.playintegrityfix.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixFailureKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixSignalSeverity
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixStage
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixCardCopy
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixHeaderFact
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixHeaderFactCopy

internal class PlayIntegrityFixCardCopyMapper {

    fun map(report: PlayIntegrityFixReport): PlayIntegrityFixCardCopy {
        return PlayIntegrityFixCardCopy(
            title = UiText.Message(PlayIntegrityFixCopyKey.TITLE),
            subtitle = subtitle(report),
            verdict = verdict(report),
            summary = summary(report),
            spoofPropertiesSectionTitle = UiText.Message(PlayIntegrityFixCopyKey.SECTION_SPOOF_PROPERTIES),
            consistencySectionTitle = UiText.Message(PlayIntegrityFixCopyKey.SECTION_CROSS_SOURCE_CONSISTENCY),
            runtimeTracesSectionTitle = UiText.Message(PlayIntegrityFixCopyKey.SECTION_RUNTIME_TRACES),
            impactSectionTitle = UiText.Message(PlayIntegrityFixCopyKey.SECTION_IMPACT),
            methodSectionTitle = UiText.Message(PlayIntegrityFixCopyKey.SECTION_DETECTION_METHODS),
            scanSummarySectionTitle = UiText.Message(PlayIntegrityFixCopyKey.SECTION_SCAN_SUMMARY),
            headerFacts = headerFacts(report),
            propertyRows = PlayIntegrityFixRowsCopyMapper.propertyRows(report),
            consistencyRows = PlayIntegrityFixRowsCopyMapper.consistencyRows(report),
            nativeRows = PlayIntegrityFixRowsCopyMapper.nativeRows(report),
            impactItems = PlayIntegrityFixImpactCopyMapper.map(report),
            methodRows = PlayIntegrityFixMethodCopyMapper.map(report),
            scanRows = PlayIntegrityFixScanCopyMapper.map(report),
        )
    }

    private fun subtitle(report: PlayIntegrityFixReport): UiText {
        return when (report.stage) {
            PlayIntegrityFixStage.LOADING -> UiText.Message(PlayIntegrityFixCopyKey.SUBTITLE_LOADING)
            PlayIntegrityFixStage.FAILED -> UiText.Message(PlayIntegrityFixCopyKey.SUBTITLE_FAILED)
            PlayIntegrityFixStage.READY -> UiText.Message(
                key = PlayIntegrityFixCopyKey.SUBTITLE_READY,
                args = listOf(
                    TextArg.Count(report.checkedPropertyCount.toLong()),
                    TextArg.Count(report.directPropertyCount.toLong()),
                    TextArg.Count(report.consistencySignals.size.toLong()),
                    TextArg.Count(report.nativeTraceCount.toLong()),
                ),
            )
        }
    }

    private fun verdict(report: PlayIntegrityFixReport): UiText {
        return when (report.stage) {
            PlayIntegrityFixStage.LOADING -> UiText.Message(PlayIntegrityFixCopyKey.VERDICT_LOADING)
            PlayIntegrityFixStage.FAILED -> UiText.Message(PlayIntegrityFixCopyKey.VERDICT_FAILED)
            PlayIntegrityFixStage.READY -> when {
                report.dangerSignalCount > 0 -> plural(
                    PlayIntegrityFixCopyKey.VERDICT_DANGER,
                    report.dangerSignalCount,
                )

                report.warningSignalCount > 0 -> plural(
                    PlayIntegrityFixCopyKey.VERDICT_REVIEW,
                    report.warningSignalCount,
                )

                !report.nativeAvailable -> UiText.Message(PlayIntegrityFixCopyKey.VERDICT_NATIVE_REDUCED)
                else -> UiText.Message(PlayIntegrityFixCopyKey.VERDICT_CLEAN)
            }
        }
    }

    private fun summary(report: PlayIntegrityFixReport): UiText {
        return when (report.stage) {
            PlayIntegrityFixStage.LOADING -> UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_LOADING)
            PlayIntegrityFixStage.FAILED -> failedSummary(report)

            PlayIntegrityFixStage.READY -> when {
                report.dangerSignalCount > 0 -> UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_DANGER)
                report.warningSignalCount > 0 -> UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_WARNING)
                report.nativeAvailable -> UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_CLEAN)
                else -> UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_NATIVE_UNAVAILABLE)
            }
        }
    }

    /**
     * A fixed scanner failure is self-authored copy and localizes; any other message is verbatim
     * diagnostic text and must stay literal.
     */
    private fun failedSummary(report: PlayIntegrityFixReport): UiText {
        if (report.failureKind == PlayIntegrityFixFailureKind.SCAN_FAILED) {
            return UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_FAILED)
        }
        return report.errorMessage?.let { UiText.Literal(it) }
            ?: UiText.Message(PlayIntegrityFixCopyKey.SUMMARY_FAILED)
    }

    private fun headerFacts(report: PlayIntegrityFixReport): List<PlayIntegrityFixHeaderFactCopy> {
        return when (report.stage) {
            PlayIntegrityFixStage.LOADING -> placeholderFacts(
                PlayIntegrityFixCopyKey.VALUE_PENDING,
                DetectorStatus.info(InfoKind.SUPPORT),
            )

            PlayIntegrityFixStage.FAILED -> placeholderFacts(
                PlayIntegrityFixCopyKey.VALUE_ERROR,
                DetectorStatus.info(InfoKind.ERROR),
            )

            PlayIntegrityFixStage.READY -> listOf(
                headerFact(
                    PlayIntegrityFixHeaderFact.DIRECT,
                    countOrNone(report.dangerSignalCount),
                    when {
                        report.dangerSignalCount > 0 -> DetectorStatus.danger()
                        !report.nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
                headerFact(
                    PlayIntegrityFixHeaderFact.REVIEW,
                    countOrNone(report.warningSignalCount),
                    when {
                        report.warningSignalCount > 0 -> DetectorStatus.warning()
                        !report.nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
                        else -> DetectorStatus.allClear()
                    },
                ),
                headerFact(
                    PlayIntegrityFixHeaderFact.PROPS,
                    countOrClean(report.directPropertyCount),
                    if (report.directPropertyCount > 0) {
                        propertyCopyStatus(report)
                    } else {
                        DetectorStatus.allClear()
                    },
                ),
                headerFact(
                    PlayIntegrityFixHeaderFact.NATIVE,
                    nativeFactValue(report),
                    nativeFactStatus(report),
                ),
            )
        }
    }

    private fun placeholderFacts(
        valueKey: PlayIntegrityFixCopyKey,
        status: DetectorStatus,
    ): List<PlayIntegrityFixHeaderFactCopy> {
        val value = UiText.Message(valueKey)
        return PlayIntegrityFixHeaderFact.entries.map { fact -> headerFact(fact, value, status) }
    }

    private fun headerFact(
        fact: PlayIntegrityFixHeaderFact,
        value: UiText,
        status: DetectorStatus,
    ): PlayIntegrityFixHeaderFactCopy {
        val labelKey = when (fact) {
            PlayIntegrityFixHeaderFact.DIRECT -> PlayIntegrityFixCopyKey.FACT_DIRECT
            PlayIntegrityFixHeaderFact.REVIEW -> PlayIntegrityFixCopyKey.FACT_REVIEW
            PlayIntegrityFixHeaderFact.PROPS -> PlayIntegrityFixCopyKey.FACT_PROPS
            PlayIntegrityFixHeaderFact.NATIVE -> PlayIntegrityFixCopyKey.FACT_NATIVE
        }
        return PlayIntegrityFixHeaderFactCopy(
            fact = fact,
            label = UiText.Message(labelKey),
            value = value,
        )
    }

    private fun nativeFactValue(report: PlayIntegrityFixReport): UiText {
        if (!report.nativeAvailable) {
            return UiText.Message(PlayIntegrityFixCopyKey.VALUE_NA)
        }
        val total = report.nativePropertyHitCount + report.nativeTraceCount
        return if (total > 0) {
            UiText.Literal(total.toString())
        } else {
            UiText.Message(PlayIntegrityFixCopyKey.VALUE_CLEAN)
        }
    }

    private fun nativeFactStatus(report: PlayIntegrityFixReport): DetectorStatus {
        return when {
            report.nativeSignals.any { it.severity == PlayIntegrityFixSignalSeverity.DANGER } ->
                DetectorStatus.danger()

            report.nativePropertyHitCount > 0 || report.nativeSignals.isNotEmpty() ->
                DetectorStatus.warning()

            report.nativeAvailable -> DetectorStatus.allClear()
            else -> DetectorStatus.info(InfoKind.SUPPORT)
        }
    }

    private fun countOrNone(count: Int): UiText {
        return if (count > 0) {
            UiText.Literal(count.toString())
        } else {
            UiText.Message(PlayIntegrityFixCopyKey.VALUE_NONE)
        }
    }

    private fun countOrClean(count: Int): UiText {
        return if (count > 0) {
            UiText.Literal(count.toString())
        } else {
            UiText.Message(PlayIntegrityFixCopyKey.VALUE_CLEAN)
        }
    }

    private fun plural(key: PlayIntegrityFixCopyKey, count: Int): UiText {
        return UiText.Plural(
            key = key,
            count = count.toLong(),
            args = listOf(TextArg.Count(count.toLong())),
        )
    }
}
