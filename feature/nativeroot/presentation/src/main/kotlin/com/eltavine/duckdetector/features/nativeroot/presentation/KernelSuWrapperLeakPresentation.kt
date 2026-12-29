package com.eltavine.duckdetector.features.nativeroot.presentation

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.nativeroot.domain.KernelSuWrapperLeakObservation
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethod
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodCopy
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodOutcome
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootMethodResult
import com.eltavine.duckdetector.features.nativeroot.domain.WrapperLeakCollection
import com.eltavine.duckdetector.features.nativeroot.domain.WrapperLeakVerdict

fun wrapperLeakMethod(observation: KernelSuWrapperLeakObservation): NativeRootMethodResult {
    val matched = observation.verdict == WrapperLeakVerdict.REPEATED_GROWTH
    val summary = wrapperLeakSummary(observation, matched)
    val observationDetail = buildString {
        append("collection=${observation.collection}; errno=${observation.error}; rounds=${observation.completedRounds}; reopens=${observation.reopens}\n")
        append("Points: baseline, then [idle, direct, reopen, direct] x3, persistence. Values are median/spread.\n")
        append(observation.points.joinToString("; ") { "${it.median}/${it.spread}" })
        if (observation.detail.isNotBlank()) append("\n${observation.detail}")
    }
    return NativeRootMethodResult(
        NativeRootMethod.KSU_WRAPPER_REFERENCE_LEAK,
        summary.canonical,
        if (matched) NativeRootMethodOutcome.WARNING else NativeRootMethodOutcome.SUPPORT,
        buildString {
            append("Reopens an existing anonymous-inode PTY wrapper through /proc/self/fd, interleaving idle and direct-terminal controls. ")
            append("file-nr is system-wide and approximate; repeated growth is supporting evidence, not KSU or root identification. ")
            append("KernelSU PR #3958 fixes the reference imbalance. A patched wrapper, a missing candidate or restricted procfs cannot exclude KSU. ")
            append("No root request is made. At most 768 wrapped reopens run once per scanner instance; results are reused on later scans, and a new scanner has a new budget. ")
            append("On affected kernels, pinned file objects can persist after descriptors close and after process exit. ")
            append("Thresholds are provisional and have not been calibrated across devices.\n")
            append(observationDetail)
        },
        copy = NativeRootMethodCopy(
            label = DomainCopyText.Message(NativeRootCopyId.METHOD_ROW_WRAPPER_LEAK),
            summary = summary.typedCopy(),
            detail = DomainCopyText.Message(
                NativeRootCopyId.WRAPPER_DETAIL,
                DomainCopyArg.Literal(observationDetail),
            ),
        ),
    )
}

private data class WrapperLeakSummary(val canonical: String, val key: NativeRootCopyId, val argument: String? = null)

private fun wrapperLeakSummary(
    observation: KernelSuWrapperLeakObservation,
    matched: Boolean,
): WrapperLeakSummary = when {
    matched -> WrapperLeakSummary("Repeated file-object growth", NativeRootCopyId.VALUE_DETECTED)
    observation.collection == WrapperLeakCollection.NOT_REQUESTED ->
        WrapperLeakSummary("Not evaluated", NativeRootCopyId.WRAPPER_SUMMARY_NOT_EVALUATED)
    observation.collection == WrapperLeakCollection.NO_CANDIDATE ->
        WrapperLeakSummary("No wrapper candidate; not evaluated", NativeRootCopyId.WRAPPER_SUMMARY_NO_CANDIDATE)
    observation.collection == WrapperLeakCollection.PERMISSION_LIMITED ->
        WrapperLeakSummary("Permission limited", NativeRootCopyId.WRAPPER_SUMMARY_PERMISSION_LIMITED)
    observation.verdict == WrapperLeakVerdict.NO_PATTERN ->
        WrapperLeakSummary("Leak pattern not observed", NativeRootCopyId.WRAPPER_SUMMARY_NO_PATTERN)
    observation.verdict == WrapperLeakVerdict.INCONCLUSIVE ->
        WrapperLeakSummary("Inconclusive", NativeRootCopyId.WRAPPER_SUMMARY_INCONCLUSIVE)
    else -> WrapperLeakSummary(
        "Unavailable: ${observation.collection}",
        NativeRootCopyId.WRAPPER_SUMMARY_UNAVAILABLE,
        observation.collection.toString(),
    )
}

private fun WrapperLeakSummary.typedCopy() = if (argument == null) {
    DomainCopyText.Message(key)
} else {
    DomainCopyText.Message(key, DomainCopyArg.Literal(argument))
}
