/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.lsposed.data.probes

import com.eltavine.duckdetector.capability.selinuxpolicy.data.DedicatedCarrierState
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

/** Localized narrative for the raw DirtySepolicy detail; carrier values and errors stay literal. */
internal val LSPosedDirtyPolicyProbeResult.detailCopy: LSPosedText
    get() {
        val tracksCopy = notesCopy ?: lsposedLiteral(notes.joinToString("\n"))
        val notesBlock = lsposedText(LSPosedRuntimeCopyKey.RT_DIRTY_NOTES_BLOCK, tracksCopy)
        val tail = failureReason?.takeIf { it.isNotBlank() }?.let { reason ->
            lsposedText(
                LSPosedRuntimeCopyKey.RT_DIRTY_APPEND,
                lsposedText(LSPosedRuntimeCopyKey.RT_DIRTY_FAILURE, lsposedLiteral(reason)),
                notesBlock,
            )
        } ?: notesBlock
        return lsposedText(
            LSPosedRuntimeCopyKey.RT_DIRTY_DETAIL,
            lsposedLiteral(carrierContext ?: "<unreadable>"),
            carrierStateCopy(carrierState),
            yesNoCopy(carrierMatchesExpected),
            passedFailedCopy(controlsPassed),
            if (stable) {
                lsposedText(LSPosedRuntimeCopyKey.RT_STABLE)
            } else {
                lsposedText(LSPosedRuntimeCopyKey.RT_UNSTABLE)
            },
            lsposedLiteral(queryMethod),
            ruleCopy(accessControlAllowed),
            yesNoCopy(negativeControlRejected),
            ruleCopy(systemServerExecmemAllowed),
            ruleCopy(magiskBinderCallAllowed),
            ruleCopy(ksuFileReadAllowed),
            ruleCopy(lsposedFileReadAllowed),
            tail,
        )
    }

internal fun dirtyPolicyTrackCopy(
    role: String,
    trusted: Boolean,
    reportable: Boolean,
    carrierContext: String?,
    controlsPassed: Boolean,
    stable: Boolean,
    failureReason: String?,
): LSPosedText {
    val statusKey = when {
        trusted -> LSPosedRuntimeCopyKey.RT_TRACK_TRUSTED
        reportable -> LSPosedRuntimeCopyKey.RT_TRACK_UNTRUSTED
        else -> LSPosedRuntimeCopyKey.RT_TRACK_UNAVAILABLE
    }
    val reasonSuffix = failureReason?.takeIf { it.isNotBlank() }?.let { " reason=$it" } ?: ""
    return lsposedText(
        LSPosedRuntimeCopyKey.RT_DIRTY_TRACK,
        lsposedLiteral(role),
        lsposedText(statusKey),
        lsposedLiteral(carrierContext ?: "<unreadable>"),
        passedFailedCopy(controlsPassed),
        yesNoCopy(stable),
        lsposedLiteral(reasonSuffix),
    )
}

internal fun LSPosedDirtyPolicyProbe.DirtyPolicyTrack.localizedSummary(): LSPosedText =
    dirtyPolicyTrackCopy(
        role = if (source == "native") "Native" else "Java",
        trusted = trusted,
        reportable = reportable,
        carrierContext = carrierContext,
        controlsPassed = controlsPassed,
        stable = stable,
        failureReason = failureReason,
    )

private fun ruleCopy(value: Boolean?): LSPosedText = lsposedText(
    when (value) {
        true -> LSPosedRuntimeCopyKey.RT_RULE_ALLOWED
        false -> LSPosedRuntimeCopyKey.RT_RULE_DENIED
        null -> LSPosedRuntimeCopyKey.RT_RULE_UNKNOWN
    },
)

private fun yesNoCopy(value: Boolean?): LSPosedText = lsposedText(
    when (value) {
        true -> LSPosedRuntimeCopyKey.RT_YES
        false -> LSPosedRuntimeCopyKey.RT_NO
        null -> LSPosedRuntimeCopyKey.RT_RULE_UNKNOWN
    },
)

private fun passedFailedCopy(value: Boolean): LSPosedText = lsposedText(
    if (value) LSPosedRuntimeCopyKey.RT_PASSED else LSPosedRuntimeCopyKey.RT_FAILED,
)

private fun carrierStateCopy(state: DedicatedCarrierState): LSPosedText = lsposedText(
    when (state) {
        DedicatedCarrierState.OK -> LSPosedRuntimeCopyKey.RT_CARRIER_OK
        DedicatedCarrierState.UNTRUSTED -> LSPosedRuntimeCopyKey.RT_CARRIER_UNTRUSTED
        DedicatedCarrierState.FAILED -> LSPosedRuntimeCopyKey.RT_FAILED
    },
)
