/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

package com.eltavine.duckdetector.features.lsposed.data.repository

import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.data.native.LSPosedNativeSnapshot
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedReadprocState
import com.eltavine.duckdetector.capability.selinuxpolicy.data.DedicatedCarrierState
import com.eltavine.duckdetector.features.lsposed.data.probes.LegacyBinderObservation
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedDirtyPolicyProbeResult
import com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedZygotePermissionProbeResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedPlural
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

internal fun LSPosedNativeSnapshot.hasCompleteEarlyHeapCoverage(): Boolean {
    return earlyHeap.captured && earlyHeap.available &&
            earlyHeap.coverageKnown && earlyHeap.coverageComplete
}

internal fun LegacyBinderObservation.summaryCopy(): LSPosedText =
    summaryCopy ?: lsposedLiteral(summary)

internal fun LegacyBinderObservation.detailCopy(): LSPosedText =
    detailCopy ?: lsposedLiteral(detail)

internal fun LSPosedDirtyPolicyProbeResult.summaryCopy(): LSPosedText = when {
    lsposedFileReadAllowed == true && lsposedFileReadTrusted &&
        carrierState == DedicatedCarrierState.OK ->
        lsposedText(LSPosedCopyKey.SM_DIRTY_LSPOSED_RULE)
    lsposedFileReadAllowed == true && carrierState == DedicatedCarrierState.OK ->
        lsposedText(LSPosedCopyKey.SM_DIRTY_LSPOSED_RULE_UNTRUSTED)
    hitCount > 0 -> lsposedPlural(LSPosedCopyKey.SM_DIRTY_RULES, hitCount)
    carrierState == DedicatedCarrierState.UNTRUSTED -> lsposedText(LSPosedCopyKey.SM_UNTRUSTED_CARRIER)
    !available && oracleReportable -> lsposedText(LSPosedCopyKey.SM_UNTRUSTED_ORACLE)
    !available && carrierState == DedicatedCarrierState.OK -> lsposedText(LSPosedCopyKey.SM_ORACLE_UNAVAILABLE)
    !available -> lsposedText(LSPosedCopyKey.SM_CARRIER_FAILED)
    else -> lsposedText(LSPosedCopyKey.VALUE_CLEAN)
}

internal fun zygotePermissionMethod(result: LSPosedZygotePermissionProbeResult): LSPosedMethodResult {
    val summaryCopy = when {
        result.mismatchCount > 0 -> lsposedPlural(LSPosedCopyKey.MS_GID_MISMATCH, result.mismatchCount)
        result.isolatedReadproc == LSPosedReadprocState.MISSING ->
            lsposedText(LSPosedCopyKey.MS_ISOLATED_READPROC_MISSING)
        !result.available -> lsposedText(LSPosedCopyKey.VALUE_PARTIAL)
        else -> lsposedPlural(LSPosedCopyKey.MS_GRANT_CLEAN, result.auditedGrantCount)
    }
    return LSPosedMethod.ZYGOTE_PERMISSIONS.result(
        summary = when {
            result.mismatchCount > 0 -> "${result.mismatchCount} permission GID mismatch(es)"
            result.isolatedReadproc == LSPosedReadprocState.MISSING -> "Isolated readproc missing"
            !result.available -> "Partial"
            else -> "${result.auditedGrantCount} grant(s) clean; isolated readproc present"
        },
        summaryCopy = summaryCopy,
        outcome = when {
            result.signals.any { it.severity == LSPosedSignalSeverity.DANGER } -> LSPosedMethodOutcome.DETECTED
            result.signals.any { it.severity == LSPosedSignalSeverity.WARNING } -> LSPosedMethodOutcome.WARNING
            !result.available -> LSPosedMethodOutcome.SUPPORT
            else -> LSPosedMethodOutcome.CLEAN
        },
        detail = "Checks granted permission GIDs in the app and inherited readproc in a plain isolated helper. " +
            result.detail,
        detailCopy = lsposedText(
            LSPosedCopyKey.MD_ZYGOTE_PERMISSIONS,
            result.detailCopy ?: lsposedLiteral(result.detail),
        ),
    )
}

internal fun LSPosedRepository.probeSummary(signals: List<LSPosedSignal>): String {
    if (signals.isEmpty()) return "Clean"
    val dangerCount = signals.count { it.severity == LSPosedSignalSeverity.DANGER }
    val warningCount = signals.count { it.severity == LSPosedSignalSeverity.WARNING }
    return when {
        dangerCount > 0 && warningCount > 0 -> "${dangerCount + warningCount} hit(s)"
        dangerCount > 0 -> "$dangerCount hit(s)"
        else -> "$warningCount review"
    }
}

internal fun probeSummaryCopy(signals: List<LSPosedSignal>): LSPosedText {
    if (signals.isEmpty()) return lsposedText(LSPosedCopyKey.VALUE_CLEAN)
    val dangerCount = signals.count { it.severity == LSPosedSignalSeverity.DANGER }
    val warningCount = signals.count { it.severity == LSPosedSignalSeverity.WARNING }
    return when {
        dangerCount > 0 && warningCount > 0 ->
            lsposedPlural(LSPosedCopyKey.MS_HIT, dangerCount + warningCount)
        dangerCount > 0 -> lsposedPlural(LSPosedCopyKey.MS_HIT, dangerCount)
        else -> lsposedPlural(LSPosedCopyKey.MS_REVIEW, warningCount)
    }
}

internal fun LSPosedRepository.runtimeProbeSummary(result: Any): String {
    return when (result) {
        is com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedRuntimeArtifactProbeResult -> when {
            !result.available -> "Unavailable"
            result.signals.isEmpty() -> "Clean"
            else -> probeSummary(result.signals)
        }
        is com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedLogcatProbeResult -> when {
            !result.available -> "Unavailable"
            result.signals.isEmpty() -> "Clean"
            else -> probeSummary(result.signals)
        }
        else -> "Unavailable"
    }
}

internal fun runtimeProbeSummaryCopy(result: Any): LSPosedText = when (result) {
    is com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedRuntimeArtifactProbeResult -> when {
        !result.available -> lsposedText(LSPosedCopyKey.VALUE_UNAVAILABLE)
        result.signals.isEmpty() -> lsposedText(LSPosedCopyKey.VALUE_CLEAN)
        else -> probeSummaryCopy(result.signals)
    }
    is com.eltavine.duckdetector.features.lsposed.data.probes.LSPosedLogcatProbeResult -> when {
        !result.available -> lsposedText(LSPosedCopyKey.VALUE_UNAVAILABLE)
        result.signals.isEmpty() -> lsposedText(LSPosedCopyKey.VALUE_CLEAN)
        else -> probeSummaryCopy(result.signals)
    }
    else -> lsposedText(LSPosedCopyKey.VALUE_UNAVAILABLE)
}

internal fun LSPosedRepository.probeOutcome(
    signals: List<LSPosedSignal>,
    available: Boolean,
): LSPosedMethodOutcome = when {
    !available -> LSPosedMethodOutcome.SUPPORT
    signals.any { it.severity == LSPosedSignalSeverity.DANGER } -> LSPosedMethodOutcome.DETECTED
    signals.any { it.severity == LSPosedSignalSeverity.WARNING } -> LSPosedMethodOutcome.WARNING
    else -> LSPosedMethodOutcome.CLEAN
}
