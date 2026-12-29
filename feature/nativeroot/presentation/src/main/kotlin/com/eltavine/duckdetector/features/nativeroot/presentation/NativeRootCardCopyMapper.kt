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
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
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

private fun m(key: NativeRootCopyId, vararg args: TextArg): UiText = UiText.Message(key, args.toList())
private fun lit(value: String): UiText = UiText.Literal(value)

internal fun attachNativeRootCopy(model: NativeRootCardModel, report: NativeRootReport): NativeRootCardModel {
    val headline = NativeRootCardCopy(
        title = m(NativeRootCopyId.TITLE),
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
    NativeRootStage.LOADING -> m(NativeRootCopyId.SUBTITLE_LOADING)
    NativeRootStage.FAILED -> m(NativeRootCopyId.SUBTITLE_FAILED)
    NativeRootStage.READY -> when {
        !report.nativeAvailable && report.findings.isEmpty() -> m(NativeRootCopyId.SUBTITLE_UNAVAILABLE)
        else -> m(
            NativeRootCopyId.SUBTITLE_READY,
            TextArg.Literal(report.pathCheckCount.toString()),
            TextArg.Literal(report.processCheckedCount.toString()),
            TextArg.Literal(report.cgroupPathCheckCount.toString()),
            TextArg.Literal(report.kernelSourceCount.toString()),
            TextArg.Literal(report.propertyCheckCount.toString()),
        )
    }
}

private fun verdictCopy(report: NativeRootReport): UiText = when (report.stage) {
    NativeRootStage.LOADING -> m(NativeRootCopyId.VERDICT_LOADING)
    NativeRootStage.FAILED -> m(NativeRootCopyId.VERDICT_FAILED)
    NativeRootStage.READY -> when {
        report.tempRootCveExploitDetected -> m(NativeRootCopyId.VERDICT_CVE)
        report.tempRootDetected -> m(NativeRootCopyId.VERDICT_TEMP_ROOT)
        report.kernelSuDetected && report.aPatchDetected -> m(NativeRootCopyId.VERDICT_KSU_APATCH)
        report.selfSuDomain -> m(NativeRootCopyId.VERDICT_SELF_SU)
        report.kernelSuDetected && report.ksuSupercallProbeHit -> m(NativeRootCopyId.VERDICT_KSU_SUPERCALL)
        report.kernelSuDetected && report.prctlProbeHit -> m(NativeRootCopyId.VERDICT_KSU_PRCTL)
        report.kernelSuDetected -> m(NativeRootCopyId.VERDICT_KSU)
        report.aPatchDetected -> m(NativeRootCopyId.VERDICT_APATCH)
        report.magiskDetected -> m(NativeRootCopyId.VERDICT_MAGISK)
        report.rootDetected -> m(NativeRootCopyId.VERDICT_ROOT)
        report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN ||
            report.kernelSuSyscallTiming.detected -> m(NativeRootCopyId.VERDICT_KSU_TIMING)
        report.hasDangerFindings -> UiText.Plural(
            NativeRootCopyId.VERDICT_DANGER_COUNT,
            report.dangerFindingCount.toLong(),
            listOf(TextArg.Count(report.dangerFindingCount.toLong())),
        )
        report.mountAnchorDriftCount > 0 -> m(NativeRootCopyId.VERDICT_MOUNT_ANCHOR_DRIFT)
        report.mountDriftSignalCount > 0 -> m(NativeRootCopyId.VERDICT_MOUNT_DRIFT_REVIEW)
        report.ksuManagerPackagePresent && report.ksuManagerTraitHitCount > 0 ->
            m(NativeRootCopyId.VERDICT_KSU_MANAGER_TRAITS)
        report.ksuManagerPackagePresent -> m(NativeRootCopyId.VERDICT_KSU_MANAGER_PKG)
        report.hasFindingWarnings -> UiText.Plural(
            NativeRootCopyId.VERDICT_WARNING_COUNT,
            report.warningFindingCount.toLong(),
            listOf(TextArg.Count(report.warningFindingCount.toLong())),
        )
        report.srcuTiming.analysis.verdict == SrcuTimingVerdict.REPEATABLE_DELAY ->
            m(NativeRootCopyId.VERDICT_SRCU_TIMING)
        report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN ->
            m(NativeRootCopyId.VERDICT_KSU_TIMING_REPEAT)
        report.wrapperLeak.verdict == WrapperLeakVerdict.REPEATED_GROWTH -> m(NativeRootCopyId.VERDICT_WRAPPER_LEAK)
        !report.nativeAvailable -> m(NativeRootCopyId.VERDICT_UNAVAILABLE)
        report.hasCoreReducedCoverage() -> m(NativeRootCopyId.VERDICT_CORE_REDUCED)
        report.hasReducedCoverage() -> m(NativeRootCopyId.VERDICT_REDUCED)
        else -> m(NativeRootCopyId.VERDICT_CLEAR)
    }
}

private fun summaryCopy(report: NativeRootReport): UiText {
    val base = when (report.stage) {
        NativeRootStage.LOADING -> m(NativeRootCopyId.SUMMARY_LOADING)
        NativeRootStage.FAILED -> report.errorMessage?.let(::lit) ?: m(NativeRootCopyId.SUMMARY_FAILED_FALLBACK)
        NativeRootStage.READY -> when {
            report.hasDangerFindings &&
                report.findings.none { it.severity == NativeRootFindingSeverity.DANGER } &&
                (report.kernelSuSyscallTiming.detected ||
                    report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN) ->
                m(NativeRootCopyId.SUMMARY_DANGER_TIMING)
            report.hasDangerFindings -> m(NativeRootCopyId.SUMMARY_DANGER)
            report.hasFindingWarnings -> m(NativeRootCopyId.SUMMARY_WARNING)
            report.srcuTiming.analysis.verdict == SrcuTimingVerdict.REPEATABLE_DELAY -> m(NativeRootCopyId.SUMMARY_SRCU)
            report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN -> m(NativeRootCopyId.SUMMARY_KSU_TIMING)
            report.wrapperLeak.verdict == WrapperLeakVerdict.REPEATED_GROWTH -> m(NativeRootCopyId.SUMMARY_WRAPPER)
            !report.nativeAvailable -> m(NativeRootCopyId.SUMMARY_UNAVAILABLE)
            report.hasCoreReducedCoverage() -> m(NativeRootCopyId.SUMMARY_CORE_REDUCED)
            report.hasReducedCoverage() -> m(NativeRootCopyId.SUMMARY_REDUCED)
            else -> m(NativeRootCopyId.SUMMARY_CLEAN)
        }
    }
    if (report.stage != NativeRootStage.READY) return base
    return when {
        report.ksuSupercallBlocked -> m(NativeRootCopyId.SUMMARY_APPEND_BLOCKED, TextArg.Nested(base))
        !report.ksuSupercallAttempted -> m(NativeRootCopyId.SUMMARY_APPEND_NOT_ATTEMPTED, TextArg.Nested(base))
        else -> base
    }
}

private fun headerCopy(report: NativeRootReport, fact: NativeRootHeaderFact): NativeRootHeaderFactCopy {
    val label = m(
        when (fact) {
            NativeRootHeaderFact.FLAGS -> NativeRootCopyId.FACT_FLAGS
            NativeRootHeaderFact.DIRECT -> NativeRootCopyId.FACT_DIRECT
            NativeRootHeaderFact.KERNEL -> NativeRootCopyId.FACT_KERNEL
            NativeRootHeaderFact.RUNTIME -> NativeRootCopyId.FACT_RUNTIME
        },
    )
    val value: UiText = when (report.stage) {
        NativeRootStage.LOADING -> m(NativeRootCopyId.VALUE_PENDING)
        NativeRootStage.FAILED -> m(NativeRootCopyId.VALUE_ERROR)
        NativeRootStage.READY -> when (fact) {
            NativeRootHeaderFact.FLAGS -> when {
                report.detectedFamilies.isEmpty() && report.nativeAvailable -> m(NativeRootCopyId.VALUE_NONE)
                report.detectedFamilies.isEmpty() -> m(NativeRootCopyId.VALUE_NA)
                report.detectedFamilies.size <= 2 -> lit(report.detectedFamilies.joinToString("/"))
                else -> m(
                    NativeRootCopyId.VALUE_FAMILIES_MORE,
                    TextArg.Literal(report.detectedFamilies.take(2).joinToString("/")),
                    TextArg.Literal((report.detectedFamilies.size - 2).toString()),
                )
            }
            NativeRootHeaderFact.DIRECT -> when {
                report.directFindings.isNotEmpty() -> lit(report.directFindings.size.toString())
                report.ksuSupercallBlocked || !report.ksuSupercallAttempted -> m(NativeRootCopyId.VALUE_LIMITED)
                else -> m(NativeRootCopyId.VALUE_CLEAN)
            }
            NativeRootHeaderFact.KERNEL -> when {
                report.kernelFindings.isNotEmpty() -> lit(report.kernelFindings.size.toString())
                report.nativeAvailable -> m(NativeRootCopyId.VALUE_CLEAN)
                else -> m(NativeRootCopyId.VALUE_NA)
            }
            NativeRootHeaderFact.RUNTIME -> if (report.runtimeFindings.isEmpty()) {
                when {
                    !report.nativeAvailable -> m(NativeRootCopyId.VALUE_NA)
                    report.hasRuntimeReducedCoverage() -> m(NativeRootCopyId.VALUE_LIMITED)
                    report.nativeAvailable -> m(NativeRootCopyId.VALUE_CLEAN)
                    else -> m(NativeRootCopyId.VALUE_NA)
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
        NativeRootStage.LOADING -> listOf(m(NativeRootCopyId.IMPACT_LOADING))
        NativeRootStage.FAILED -> listOf(report.errorMessage?.let(::lit) ?: m(NativeRootCopyId.IMPACT_FAILED_FALLBACK))
        NativeRootStage.READY -> buildList {
            when {
                report.hasDangerFindings -> add(
                    if (report.findings.none { it.severity == NativeRootFindingSeverity.DANGER } &&
                        (report.kernelSuSyscallTiming.detected ||
                            report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN)
                    ) m(NativeRootCopyId.IMPACT_DANGER_TIMING) else m(NativeRootCopyId.IMPACT_DANGER),
                )
                report.hasFindingWarnings -> add(m(NativeRootCopyId.IMPACT_WARNING))
                report.srcuTiming.analysis.verdict == SrcuTimingVerdict.REPEATABLE_DELAY -> add(m(NativeRootCopyId.IMPACT_SRCU))
                report.kernelSuTiming.verdict == KernelSuTimingVerdict.REPEATED_PATTERN -> add(m(NativeRootCopyId.IMPACT_KSU_TIMING))
                report.wrapperLeak.verdict == WrapperLeakVerdict.REPEATED_GROWTH -> add(m(NativeRootCopyId.IMPACT_WRAPPER))
                report.nativeAvailable -> add(
                    if (report.hasReducedCoverage()) m(NativeRootCopyId.IMPACT_REDUCED) else m(NativeRootCopyId.IMPACT_CLEAN),
                )
            }
            add(
                if (report.nativeAvailable) {
                    if (report.hasReducedCoverage()) m(NativeRootCopyId.IMPACT_SUPPORT_REDUCED)
                    else m(NativeRootCopyId.IMPACT_SUPPORT_CLEAN)
                } else {
                    m(NativeRootCopyId.IMPACT_SUPPORT_UNAVAILABLE)
                },
            )
        }
    }
    return rows.mapIndexed { index, row -> row.copy(copyText = texts.getOrElse(index) { lit(row.text) }) }
}
