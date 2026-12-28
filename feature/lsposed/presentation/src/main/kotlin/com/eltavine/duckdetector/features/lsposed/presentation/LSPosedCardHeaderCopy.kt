/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.lsposed.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedPlural
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import com.eltavine.duckdetector.features.lsposed.domain.hasReducedCoverage
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedHeaderFact
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedHeaderFactCopy

internal fun buildSubtitleCopy(report: LSPosedReport): UiText {
    return when (report.stage) {
        LSPosedStage.LOADING -> lsposedText(LSPosedCopyKey.SUBTITLE_LOADING)
        LSPosedStage.FAILED -> lsposedText(LSPosedCopyKey.SUBTITLE_FAILED)
        LSPosedStage.READY -> {
            val parts = buildList {
                add(lsposedPlural(LSPosedCopyKey.SUBTITLE_UNIT_MANAGER, report.managerPackageCount))
                add(lsposedPlural(LSPosedCopyKey.SUBTITLE_UNIT_MODULE, report.moduleAppCount))
                add(lsposedPlural(LSPosedCopyKey.SUBTITLE_UNIT_NATIVE, report.nativeTraceCount))
                if (report.dirtyPolicyAvailable || report.policySignalCount > 0) {
                    add(lsposedPlural(LSPosedCopyKey.SUBTITLE_UNIT_POLICY, report.policySignalCount))
                }
            }
            parts.reduce { acc, part ->
                lsposedText(LSPosedCopyKey.SUBTITLE_SEPARATOR, acc, part)
            }
        }
    }
}

internal fun buildVerdictCopy(report: LSPosedReport): UiText {
    return when (report.stage) {
        LSPosedStage.LOADING -> lsposedText(LSPosedCopyKey.VERDICT_LOADING)
        LSPosedStage.FAILED -> lsposedText(LSPosedCopyKey.VERDICT_FAILED)
        LSPosedStage.READY -> when {
            report.lsposedPolicyRuleExposed -> lsposedText(LSPosedCopyKey.VERDICT_POLICY_RULE)
            report.hasDangerSignals -> lsposedPlural(
                LSPosedCopyKey.VERDICT_HIGH_RISK,
                report.dangerSignalCount,
            )
            report.policySignalCount > 0 -> lsposedText(LSPosedCopyKey.VERDICT_POLICY_SIGNALS)
            report.hasZygoteGroupWarning() -> lsposedText(LSPosedCopyKey.VERDICT_ZYGOTE_REVIEW)
            report.hasStartupIoWarning() -> lsposedText(LSPosedCopyKey.VERDICT_STARTUP_REVIEW)
            report.hasWarningSignals -> lsposedPlural(
                LSPosedCopyKey.VERDICT_WARNING_SIGNALS,
                report.warningSignalCount,
            )
            report.hasReducedCoverage() -> lsposedText(LSPosedCopyKey.VERDICT_REDUCED)
            else -> lsposedText(LSPosedCopyKey.VERDICT_CLEAN)
        }
    }
}

internal fun buildSummaryCopy(report: LSPosedReport): UiText {
    return when (report.stage) {
        LSPosedStage.LOADING -> lsposedText(LSPosedCopyKey.SUMMARY_LOADING)
        LSPosedStage.FAILED -> report.errorMessage?.let(::lsposedLiteral)
            ?: lsposedText(LSPosedCopyKey.SUMMARY_FAILED_FALLBACK)
        LSPosedStage.READY -> when {
            report.hasDangerSignals -> lsposedText(LSPosedCopyKey.SUMMARY_DANGER)
            report.hasZygoteGroupWarning() -> lsposedText(LSPosedCopyKey.SUMMARY_ZYGOTE)
            report.hasStartupIoWarning() -> lsposedText(LSPosedCopyKey.SUMMARY_STARTUP)
            report.hasWarningSignals -> lsposedText(LSPosedCopyKey.SUMMARY_WARNING)
            report.hasReducedCoverage() -> lsposedText(LSPosedCopyKey.SUMMARY_REDUCED)
            else -> lsposedText(LSPosedCopyKey.SUMMARY_CLEAN)
        }
    }
}

internal fun buildHeaderFactsCopy(report: LSPosedReport): List<LSPosedHeaderFactCopy> {
    return when (report.stage) {
        LSPosedStage.LOADING -> placeholderFactsCopy(lsposedText(LSPosedCopyKey.VALUE_PENDING))
        LSPosedStage.FAILED -> placeholderFactsCopy(lsposedText(LSPosedCopyKey.VALUE_ERROR))
        LSPosedStage.READY -> listOf(
            factCopy(
                LSPosedHeaderFact.CRITICAL,
                headerCountCopy(report.dangerSignalCount, report.hasReducedCoverage()),
            ),
            factCopy(
                LSPosedHeaderFact.REVIEW,
                headerCountCopy(report.warningSignalCount, report.hasReducedCoverage()),
            ),
            factCopy(
                LSPosedHeaderFact.BRIDGE,
                if (report.binderHitCount > 0) {
                    lsposedLiteral(report.binderHitCount.toString())
                } else {
                    lsposedText(LSPosedCopyKey.VALUE_CLEAN)
                },
            ),
            factCopy(
                LSPosedHeaderFact.PACKAGES,
                when {
                    report.packageSignalCount > 0 ->
                        lsposedLiteral(report.packageSignalCount.toString())
                    report.packageVisibility == LSPosedPackageVisibility.FULL ->
                        lsposedText(LSPosedCopyKey.VALUE_CLEAN)
                    else -> report.packageVisibility.copyLabel()
                },
            ),
        )
    }
}

private fun placeholderFactsCopy(value: UiText): List<LSPosedHeaderFactCopy> =
    LSPosedHeaderFact.entries.map { factCopy(it, value) }

private fun factCopy(fact: LSPosedHeaderFact, value: UiText): LSPosedHeaderFactCopy =
    LSPosedHeaderFactCopy(fact = fact, label = fact.copyLabel(), value = value)

private fun headerCountCopy(count: Int, reducedCoverage: Boolean): UiText = when {
    count > 0 -> lsposedLiteral(count.toString())
    reducedCoverage -> lsposedText(LSPosedCopyKey.VALUE_NA)
    else -> lsposedText(LSPosedCopyKey.VALUE_NONE)
}

internal fun buildImpactCopy(report: LSPosedReport): List<UiText> {
    return when (report.stage) {
        LSPosedStage.LOADING -> listOf(lsposedText(LSPosedCopyKey.IMPACT_LOADING))
        LSPosedStage.FAILED -> listOf(
            report.errorMessage?.let(::lsposedLiteral)
                ?: lsposedText(LSPosedCopyKey.IMPACT_FAILED_FALLBACK),
        )
        LSPosedStage.READY -> when {
            report.hasDangerSignals -> listOf(
                lsposedText(LSPosedCopyKey.IMPACT_DANGER_1),
                lsposedText(LSPosedCopyKey.IMPACT_DANGER_2),
            )
            report.hasWarningSignals -> listOf(
                lsposedText(
                    when {
                        report.hasZygoteGroupWarning() -> LSPosedCopyKey.IMPACT_WARNING_ZYGOTE
                        report.hasStartupIoWarning() -> LSPosedCopyKey.IMPACT_WARNING_STARTUP
                        else -> LSPosedCopyKey.IMPACT_WARNING_GENERIC
                    },
                ),
                lsposedText(LSPosedCopyKey.IMPACT_WARNING_COMMON),
            )
            report.hasReducedCoverage() -> listOf(
                lsposedText(LSPosedCopyKey.IMPACT_REDUCED_1),
                lsposedText(LSPosedCopyKey.IMPACT_REDUCED_2),
            )
            else -> listOf(
                lsposedText(LSPosedCopyKey.IMPACT_CLEAN_1),
                lsposedText(LSPosedCopyKey.IMPACT_CLEAN_2),
            )
        }
    }
}
