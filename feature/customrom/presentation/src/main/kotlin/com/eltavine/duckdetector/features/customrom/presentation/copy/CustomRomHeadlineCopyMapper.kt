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
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.CustomRomStage
import com.eltavine.duckdetector.features.customrom.domain.hasReducedCoverage

internal data class CustomRomHeadlineCopy(
    val subtitle: UiText,
    val verdict: UiText,
    val summary: UiText,
    val headerFacts: List<CustomRomFactCopy>,
    val impactItems: List<CustomRomImpactCopy>,
    val sections: CustomRomSectionsCopy,
)

/** Localizes the card headline, header facts, impact guidance, and section names. */
internal class CustomRomHeadlineCopyMapper {

    fun map(report: CustomRomReport): CustomRomHeadlineCopy = CustomRomHeadlineCopy(
        subtitle = subtitle(report),
        verdict = verdict(report),
        summary = summary(report),
        headerFacts = headerFacts(report),
        impactItems = impactItems(report),
        sections = sections(),
    )

    private fun subtitle(report: CustomRomReport): UiText = when (report.stage) {
        CustomRomStage.LOADING -> message(CustomRomCopyKey.SUBTITLE_LOADING)
        CustomRomStage.FAILED -> message(CustomRomCopyKey.SUBTITLE_FAILED)
        CustomRomStage.READY -> if (report.propertyAreaAvailable) {
            message(
                CustomRomCopyKey.SUBTITLE_READY_FULL,
                count(report.checkedPropertyCount),
                count(report.checkedModificationPropertyCount),
                count(report.checkedPackageCount),
                count(report.checkedServiceCount),
            )
        } else {
            message(
                CustomRomCopyKey.SUBTITLE_READY_NO_MOD,
                count(report.checkedPropertyCount),
                count(report.checkedPackageCount),
                count(report.checkedServiceCount),
            )
        }
    }

    private fun verdict(report: CustomRomReport): UiText = when (report.stage) {
        CustomRomStage.LOADING -> message(CustomRomCopyKey.VERDICT_LOADING)
        CustomRomStage.FAILED -> message(CustomRomCopyKey.VERDICT_FAILED)
        CustomRomStage.READY -> verdictReady(report)
    }

    private fun verdictReady(report: CustomRomReport): UiText {
        val parts = buildList {
            if (report.detectedRoms.isNotEmpty()) {
                add(
                    if (report.detectedRoms.size == 1) {
                        message(
                            CustomRomCopyKey.VERDICT_ROM_SINGLE,
                            romDisplayArg(report, report.detectedRoms.first()),
                        )
                    } else {
                        message(CustomRomCopyKey.VERDICT_ROM_MULTIPLE, count(report.detectedRoms.size))
                    },
                )
            }
            if (report.modificationFindings.isNotEmpty()) {
                add(plural(CustomRomCopyKey.PLURAL_VERDICT_MODIFICATIONS, report.modificationFindings.size))
            }
            if (report.symbolFindings.isNotEmpty()) {
                add(plural(CustomRomCopyKey.PLURAL_VERDICT_SYMBOL_TRACES, report.symbolFindings.size))
            }
        }
        if (parts.isNotEmpty()) {
            return message(CustomRomCopyKey.VERDICT_DETECTED, nested(joinParts(parts)))
        }
        return if (report.hasReducedCoverage()) {
            message(CustomRomCopyKey.VERDICT_REDUCED)
        } else {
            message(CustomRomCopyKey.VERDICT_NO_SIGNATURES)
        }
    }

    private fun joinParts(parts: List<UiText>): UiText =
        parts.reduce { accumulated, next ->
            message(CustomRomCopyKey.VERDICT_JOINED, nested(accumulated), nested(next))
        }

    private fun summary(report: CustomRomReport): UiText = when (report.stage) {
        CustomRomStage.LOADING -> message(CustomRomCopyKey.SUMMARY_LOADING)
        CustomRomStage.FAILED -> if (!report.errorMessageIsFallback) {
            report.errorMessage?.let(::literal) ?: message(CustomRomCopyKey.SUMMARY_FAILED)
        } else {
            message(CustomRomCopyKey.SUMMARY_FAILED)
        }
        CustomRomStage.READY -> when {
            report.hasIndicators -> message(CustomRomCopyKey.SUMMARY_DETECTED)
            !report.nativeAvailable -> message(CustomRomCopyKey.SUMMARY_NATIVE_UNAVAILABLE)
            report.hasReducedCoverage() -> message(CustomRomCopyKey.SUMMARY_REDUCED_COVERAGE)
            else -> message(CustomRomCopyKey.SUMMARY_CLEAN)
        }
    }

    private fun headerFacts(report: CustomRomReport): List<CustomRomFactCopy> = when (report.stage) {
        CustomRomStage.LOADING -> placeholderFacts(
            value = message(CustomRomCopyKey.VALUE_PENDING),
            status = DetectorStatus.info(InfoKind.SUPPORT),
        )
        CustomRomStage.FAILED -> placeholderFacts(
            value = message(CustomRomCopyKey.VALUE_ERROR),
            status = DetectorStatus.info(InfoKind.ERROR),
        )
        CustomRomStage.READY -> listOf(
            romsFact(report),
            buildFact(report),
            runtimeFact(report),
            nativeFact(report),
        )
    }

    private fun placeholderFacts(value: UiText, status: DetectorStatus): List<CustomRomFactCopy> = listOf(
        fact(CustomRomCopyKey.LABEL_ROMS, value, status),
        fact(CustomRomCopyKey.LABEL_BUILD, value, status),
        fact(CustomRomCopyKey.LABEL_RUNTIME, value, status),
        fact(CustomRomCopyKey.LABEL_NATIVE, value, status),
    )

    private fun fact(label: CustomRomCopyKey, value: UiText, status: DetectorStatus): CustomRomFactCopy =
        CustomRomFactCopy(label = message(label), value = value, status = status)

    private fun romsFact(report: CustomRomReport): CustomRomFactCopy {
        val roms = report.detectedRoms
        val value = when {
            roms.isEmpty() -> message(CustomRomCopyKey.VALUE_NONE)
            roms.size == 1 -> romDisplayName(report, roms.first())
            roms.size == 2 -> romPairDisplayName(report, roms)
            else -> {
                val pair = romPairDisplayName(report, roms)
                message(
                    CustomRomCopyKey.VALUE_ROM_OVERFLOW,
                    if (pair is UiText.Literal) raw(pair.value) else nested(pair),
                    count(roms.size - 2),
                )
            }
        }
        val status = when {
            roms.isNotEmpty() -> DetectorStatus.warning()
            report.hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
        return fact(CustomRomCopyKey.LABEL_ROMS, value, status)
    }

    private fun buildFact(report: CustomRomReport): CustomRomFactCopy {
        val count = report.buildSignalCount + report.modificationSignalCount
        val value = when {
            count > 0 -> literal(count.toString())
            !report.propertyAreaAvailable -> message(CustomRomCopyKey.VALUE_UNAVAILABLE)
            else -> message(CustomRomCopyKey.VALUE_NONE)
        }
        val status = when {
            count > 0 -> DetectorStatus.warning()
            !report.propertyAreaAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
        return fact(CustomRomCopyKey.LABEL_BUILD, value, status)
    }

    private fun runtimeFact(report: CustomRomReport): CustomRomFactCopy {
        val count = report.runtimeSignalCount
        val value = when {
            count > 0 -> literal(count.toString())
            report.packageVisibility == CustomRomPackageVisibility.RESTRICTED -> message(CustomRomCopyKey.VALUE_SCOPED)
            report.packageVisibility == CustomRomPackageVisibility.UNKNOWN -> message(CustomRomCopyKey.VALUE_UNAVAILABLE)
            else -> message(CustomRomCopyKey.VALUE_NONE)
        }
        val status = when {
            count > 0 -> DetectorStatus.warning()
            report.packageVisibility != CustomRomPackageVisibility.FULL -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
        return fact(CustomRomCopyKey.LABEL_RUNTIME, value, status)
    }

    private fun nativeFact(report: CustomRomReport): CustomRomFactCopy {
        val count = report.nativeSignalCount
        val value = when {
            !report.nativeAvailable -> message(CustomRomCopyKey.VALUE_NA)
            count > 0 -> literal(count.toString())
            else -> message(CustomRomCopyKey.VALUE_NONE)
        }
        val status = when {
            count > 0 -> DetectorStatus.warning()
            !report.nativeAvailable -> DetectorStatus.info(InfoKind.SUPPORT)
            report.hasReducedCoverage() -> DetectorStatus.info(InfoKind.SUPPORT)
            else -> DetectorStatus.allClear()
        }
        return fact(CustomRomCopyKey.LABEL_NATIVE, value, status)
    }

    private fun impactItems(report: CustomRomReport): List<CustomRomImpactCopy> = when (report.stage) {
        CustomRomStage.LOADING -> listOf(
            impact(CustomRomCopyKey.TEXT_IMPACT_GATHERING, DetectorStatus.info(InfoKind.SUPPORT)),
        )
        CustomRomStage.FAILED -> listOf(
            CustomRomImpactCopy(
                text = if (!report.errorMessageIsFallback) {
                    report.errorMessage?.let(::literal)
                        ?: message(CustomRomCopyKey.TEXT_IMPACT_FAILED_FALLBACK)
                } else {
                    message(CustomRomCopyKey.TEXT_IMPACT_FAILED_FALLBACK)
                },
                status = DetectorStatus.info(InfoKind.ERROR),
            ),
        )
        CustomRomStage.READY -> impactReady(report)
    }

    private fun impactReady(report: CustomRomReport): List<CustomRomImpactCopy> {
        val items = mutableListOf<CustomRomImpactCopy>()
        if (report.hasIndicators) {
            items += impact(CustomRomCopyKey.TEXT_IMPACT_AFTERMARKET, DetectorStatus.warning())
            items += impact(CustomRomCopyKey.TEXT_IMPACT_ATTESTATION, DetectorStatus.warning())
            items += impact(CustomRomCopyKey.TEXT_IMPACT_NOT_PROOF, DetectorStatus.info(InfoKind.SUPPORT))
            return items
        }
        when {
            !report.nativeAvailable -> items += impact(
                CustomRomCopyKey.TEXT_IMPACT_NATIVE_UNAVAILABLE,
                DetectorStatus.info(InfoKind.SUPPORT),
            )
            report.hasReducedCoverage() -> items += impact(
                CustomRomCopyKey.TEXT_IMPACT_REDUCED_COVERAGE,
                DetectorStatus.info(InfoKind.SUPPORT),
            )
            else -> items += impact(CustomRomCopyKey.TEXT_IMPACT_NO_COMMON_TRACES, DetectorStatus.allClear())
        }
        if (report.packageVisibility != CustomRomPackageVisibility.FULL) {
            val key = if (report.packageVisibility == CustomRomPackageVisibility.RESTRICTED) {
                CustomRomCopyKey.TEXT_IMPACT_PACKAGE_SCOPED
            } else {
                CustomRomCopyKey.TEXT_IMPACT_PACKAGE_UNAVAILABLE
            }
            items += impact(key, DetectorStatus.info(InfoKind.SUPPORT))
        }
        items += impact(CustomRomCopyKey.TEXT_IMPACT_ABSENCE_NOT_PROOF, DetectorStatus.info(InfoKind.SUPPORT))
        return items
    }

    private fun impact(key: CustomRomCopyKey, status: DetectorStatus): CustomRomImpactCopy =
        CustomRomImpactCopy(text = message(key), status = status)

    private fun sections(): CustomRomSectionsCopy = CustomRomSectionsCopy(
        buildSignals = message(CustomRomCopyKey.SECTION_BUILD_SIGNALS),
        runtimeSignals = message(CustomRomCopyKey.SECTION_RUNTIME_SIGNALS),
        frameworkTraces = message(CustomRomCopyKey.SECTION_FRAMEWORK_TRACES),
        impact = message(CustomRomCopyKey.SECTION_IMPACT),
        methods = message(CustomRomCopyKey.SECTION_METHODS),
        scanSummary = message(CustomRomCopyKey.SECTION_SCAN_SUMMARY),
    )
}
