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

package com.eltavine.duckdetector.features.nativeroot.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuTimingVerdict
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootCopyKey
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootFindingSeverity
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootReport
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootStage
import com.eltavine.duckdetector.features.nativeroot.domain.SrcuTimingVerdict
import com.eltavine.duckdetector.features.nativeroot.domain.WrapperLeakVerdict
import com.eltavine.duckdetector.features.nativeroot.domain.hasCoreReducedCoverage
import com.eltavine.duckdetector.features.nativeroot.domain.hasReducedCoverage
import com.eltavine.duckdetector.features.nativeroot.domain.hasRuntimeReducedCoverage
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootCardCopy
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootCardModel
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootHeaderFact
import com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootHeaderFactCopy

private fun m(key: NativeRootCopyKey, vararg args: TextArg): UiText = UiText.Message(key, args.toList())
private fun lit(value: String): UiText = UiText.Literal(value)

internal fun attachNativeRootCopy(model: NativeRootCardModel, report: NativeRootReport): NativeRootCardModel {
    val headline = NativeRootCardCopy(
        title = m(NativeRootCopyKey.TITLE),
        subtitle = subtitleCopy(report),
        verdict = verdictCopy(report),
        summary = summaryCopy(report),
    )
    return model.copy(
        copy = headline,
        headerFacts = model.headerFacts.map { fact -> fact.copy(copy = headerCopy(report, fact.fact)) },
        nativeRows = typedNativeRows(model.nativeRows, report),
        runtimeRows = typedFindingRows(model.runtimeRows, report, report.runtimeFindings, runtimePlaceholderKeys),
        kernelRows = typedFindingRows(model.kernelRows, report, report.kernelFindings, kernelPlaceholderKeys),
        propertyRows = typedFindingRows(model.propertyRows, report, report.propertyFindings, propertyPlaceholderKeys),
        impactItems = typedImpactItems(model.impactItems, report),
        methodRows = typedMethodRows(model.methodRows, report),
        scanRows = typedScanRows(model.scanRows, report),
    )
}

private fun subtitleCopy(report: NativeRootReport): UiText = when (report.stage) {
    NativeRootStage.LOADING -> m(NativeRootCopyKey.SUBTITLE_LOADING)
    NativeRootStage.FAILED -> m(NativeRootCopyKey.SUBTITLE_FAILED)
    NativeRootStage.READY -> when {
        !report.nativeAvailable && report.findings.isEmpty() -> m(NativeRootCopyKey.SUBTITLE_UNAVAILABLE)
        else -> m(
            NativeRootCopyKey.SUBTITLE_READY,
            TextArg.Literal(report.pathCheckCount.toString()),
            TextArg.Literal(report.processCheckedCount.toString()),
            TextArg.Literal(report.cgroupPathCheckCount.toString()),
            TextArg.Literal(report.kernelSourceCount.toString()),
            TextArg.Literal(report.propertyCheckCount.toString()),
        )
    }
}

private fun verdictCopy(report: NativeRootReport): UiText = when (report.stage) {
    NativeRootStage.LOADING -> m(NativeRootCopyKey.VERDICT_LOADING)
    NativeRootStage.FAILED -> m(NativeRootCopyKey.VERDICT_FAILED)
    NativeRootStage.READY -> when {
        report.tempRootCveExploitDetected -> m(NativeRootCopyKey.VERDICT_CVE)
        report.tempRootDetected -> m(NativeRootCopyKey.VERDICT_TEMP_ROOT)
        report.kernelSuDetected && report.aPatchDetected -> m(NativeRootCopyKey.VERDICT_KSU_APATCH)
        report.selfSuDomain -> m(NativeRootCopyKey.VERDICT_SELF_SU)
        report.kernelSuDetected && report.ksuSupercallProbeHit -> m(NativeRootCopyKey.VERDICT_KSU_SUPERCALL)
        report.kernelSuDetected && report.prctlProbeHit -> m(NativeRootCopyKey.VERDICT_KSU_PRCTL)
        report.kernelSuDetected -> m(NativeRootCopyKey.VERDICT_KSU)
        report.aPatchDetected -> m(NativeRootCopyKey.VERDICT_APATCH)
        report.magiskDetected -> m(NativeRootCopyKey.VERDICT_MAGISK)
        report.rootDetected -> m(NativeRootCopyKey.VERDICT_ROOT)
        report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN ||
            report.kernelSuSyscallTiming.detected -> m(NativeRootCopyKey.VERDICT_KSU_TIMING)
        report.hasDangerFindings -> UiText.Plural(
            NativeRootCopyKey.VERDICT_DANGER_COUNT,
            report.dangerFindingCount.toLong(),
            listOf(TextArg.Count(report.dangerFindingCount.toLong())),
        )
        report.mountAnchorDriftCount > 0 -> m(NativeRootCopyKey.VERDICT_MOUNT_ANCHOR_DRIFT)
        report.mountDriftSignalCount > 0 -> m(NativeRootCopyKey.VERDICT_MOUNT_DRIFT_REVIEW)
        report.ksuManagerPackagePresent && report.ksuManagerTraitHitCount > 0 ->
            m(NativeRootCopyKey.VERDICT_KSU_MANAGER_TRAITS)
        report.ksuManagerPackagePresent -> m(NativeRootCopyKey.VERDICT_KSU_MANAGER_PKG)
        report.hasFindingWarnings -> UiText.Plural(
            NativeRootCopyKey.VERDICT_WARNING_COUNT,
            report.warningFindingCount.toLong(),
            listOf(TextArg.Count(report.warningFindingCount.toLong())),
        )
        report.srcuTiming.analysis.verdict == SrcuTimingVerdict.REPEATABLE_DELAY ->
            m(NativeRootCopyKey.VERDICT_SRCU_TIMING)
        report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN ->
            m(NativeRootCopyKey.VERDICT_KSU_TIMING_REPEAT)
        report.wrapperLeak.verdict == WrapperLeakVerdict.REPEATED_GROWTH -> m(NativeRootCopyKey.VERDICT_WRAPPER_LEAK)
        !report.nativeAvailable -> m(NativeRootCopyKey.VERDICT_UNAVAILABLE)
        report.hasCoreReducedCoverage() -> m(NativeRootCopyKey.VERDICT_CORE_REDUCED)
        report.hasReducedCoverage() -> m(NativeRootCopyKey.VERDICT_REDUCED)
        else -> m(NativeRootCopyKey.VERDICT_CLEAR)
    }
}

private fun summaryCopy(report: NativeRootReport): UiText {
    val base = when (report.stage) {
        NativeRootStage.LOADING -> m(NativeRootCopyKey.SUMMARY_LOADING)
        NativeRootStage.FAILED -> report.errorMessage?.let(::lit) ?: m(NativeRootCopyKey.SUMMARY_FAILED_FALLBACK)
        NativeRootStage.READY -> when {
            report.hasDangerFindings &&
                report.findings.none { it.severity == NativeRootFindingSeverity.DANGER } &&
                (report.kernelSuSyscallTiming.detected ||
                    report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN) ->
                m(NativeRootCopyKey.SUMMARY_DANGER_TIMING)
            report.hasDangerFindings -> m(NativeRootCopyKey.SUMMARY_DANGER)
            report.hasFindingWarnings -> m(NativeRootCopyKey.SUMMARY_WARNING)
            report.srcuTiming.analysis.verdict == SrcuTimingVerdict.REPEATABLE_DELAY -> m(NativeRootCopyKey.SUMMARY_SRCU)
            report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN -> m(NativeRootCopyKey.SUMMARY_KSU_TIMING)
            report.wrapperLeak.verdict == WrapperLeakVerdict.REPEATED_GROWTH -> m(NativeRootCopyKey.SUMMARY_WRAPPER)
            !report.nativeAvailable -> m(NativeRootCopyKey.SUMMARY_UNAVAILABLE)
            report.hasCoreReducedCoverage() -> m(NativeRootCopyKey.SUMMARY_CORE_REDUCED)
            report.hasReducedCoverage() -> m(NativeRootCopyKey.SUMMARY_REDUCED)
            else -> m(NativeRootCopyKey.SUMMARY_CLEAN)
        }
    }
    if (report.stage != NativeRootStage.READY) return base
    return when {
        report.ksuSupercallBlocked -> m(NativeRootCopyKey.SUMMARY_APPEND_BLOCKED, TextArg.Nested(base))
        !report.ksuSupercallAttempted -> m(NativeRootCopyKey.SUMMARY_APPEND_NOT_ATTEMPTED, TextArg.Nested(base))
        else -> base
    }
}

private fun headerCopy(report: NativeRootReport, fact: NativeRootHeaderFact): NativeRootHeaderFactCopy {
    val label = m(
        when (fact) {
            NativeRootHeaderFact.FLAGS -> NativeRootCopyKey.FACT_FLAGS
            NativeRootHeaderFact.DIRECT -> NativeRootCopyKey.FACT_DIRECT
            NativeRootHeaderFact.KERNEL -> NativeRootCopyKey.FACT_KERNEL
            NativeRootHeaderFact.RUNTIME -> NativeRootCopyKey.FACT_RUNTIME
        },
    )
    val value: UiText = when (report.stage) {
        NativeRootStage.LOADING -> m(NativeRootCopyKey.VALUE_PENDING)
        NativeRootStage.FAILED -> m(NativeRootCopyKey.VALUE_ERROR)
        NativeRootStage.READY -> when (fact) {
            NativeRootHeaderFact.FLAGS -> when {
                report.detectedFamilies.isEmpty() && report.nativeAvailable -> m(NativeRootCopyKey.VALUE_NONE)
                report.detectedFamilies.isEmpty() -> m(NativeRootCopyKey.VALUE_NA)
                report.detectedFamilies.size <= 2 -> lit(report.detectedFamilies.joinToString("/"))
                else -> m(
                    NativeRootCopyKey.VALUE_FAMILIES_MORE,
                    TextArg.Literal(report.detectedFamilies.take(2).joinToString("/")),
                    TextArg.Literal((report.detectedFamilies.size - 2).toString()),
                )
            }
            NativeRootHeaderFact.DIRECT -> when {
                report.directFindings.isNotEmpty() -> lit(report.directFindings.size.toString())
                report.ksuSupercallBlocked || !report.ksuSupercallAttempted -> m(NativeRootCopyKey.VALUE_LIMITED)
                else -> m(NativeRootCopyKey.VALUE_CLEAN)
            }
            NativeRootHeaderFact.KERNEL -> when {
                report.kernelFindings.isNotEmpty() -> lit(report.kernelFindings.size.toString())
                report.nativeAvailable -> m(NativeRootCopyKey.VALUE_CLEAN)
                else -> m(NativeRootCopyKey.VALUE_NA)
            }
            NativeRootHeaderFact.RUNTIME -> if (report.runtimeFindings.isEmpty()) {
                when {
                    !report.nativeAvailable -> m(NativeRootCopyKey.VALUE_NA)
                    report.hasRuntimeReducedCoverage() -> m(NativeRootCopyKey.VALUE_LIMITED)
                    report.nativeAvailable -> m(NativeRootCopyKey.VALUE_CLEAN)
                    else -> m(NativeRootCopyKey.VALUE_NA)
                }
            } else {
                lit(report.runtimeFindings.size.toString())
            }
        }
    }
    return NativeRootHeaderFactCopy(label = label, value = value)
}

private fun typedImpactItems(
    rows: List<com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootImpactItemModel>,
    report: NativeRootReport,
): List<com.eltavine.duckdetector.features.nativeroot.presentation.model.NativeRootImpactItemModel> {
    val texts: List<UiText> = when (report.stage) {
        NativeRootStage.LOADING -> listOf(m(NativeRootCopyKey.IMPACT_LOADING))
        NativeRootStage.FAILED -> listOf(report.errorMessage?.let(::lit) ?: m(NativeRootCopyKey.IMPACT_FAILED_FALLBACK))
        NativeRootStage.READY -> buildList {
            when {
                report.hasDangerFindings -> add(
                    if (report.findings.none { it.severity == NativeRootFindingSeverity.DANGER } &&
                        (report.kernelSuSyscallTiming.detected ||
                            report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN)
                    ) m(NativeRootCopyKey.IMPACT_DANGER_TIMING) else m(NativeRootCopyKey.IMPACT_DANGER),
                )
                report.hasFindingWarnings -> add(m(NativeRootCopyKey.IMPACT_WARNING))
                report.srcuTiming.analysis.verdict == SrcuTimingVerdict.REPEATABLE_DELAY -> add(m(NativeRootCopyKey.IMPACT_SRCU))
                report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN -> add(m(NativeRootCopyKey.IMPACT_KSU_TIMING))
                report.wrapperLeak.verdict == WrapperLeakVerdict.REPEATED_GROWTH -> add(m(NativeRootCopyKey.IMPACT_WRAPPER))
                report.nativeAvailable -> add(
                    if (report.hasReducedCoverage()) m(NativeRootCopyKey.IMPACT_REDUCED) else m(NativeRootCopyKey.IMPACT_CLEAN),
                )
            }
            add(
                if (report.nativeAvailable) {
                    if (report.hasReducedCoverage()) m(NativeRootCopyKey.IMPACT_SUPPORT_REDUCED)
                    else m(NativeRootCopyKey.IMPACT_SUPPORT_CLEAN)
                } else {
                    m(NativeRootCopyKey.IMPACT_SUPPORT_UNAVAILABLE)
                },
            )
        }
    }
    return rows.mapIndexed { index, row -> row.copy(copyText = texts.getOrElse(index) { lit(row.text) }) }
}