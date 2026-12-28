/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.lsposed.data.probes

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.localized
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText

internal fun dirtyPolicySignal(
    verdict: LSPosedDirtyPolicyProbe.RuleVerdict?,
    id: String,
    label: String,
    labelKey: LSPosedCopyKey,
    detailKey: LSPosedCopyKey,
    sources: String,
    severity: LSPosedSignalSeverity,
    detail: String,
): LSPosedSignal? {
    if (verdict?.allowed != true) return null
    val baseCopy = lsposedText(detailKey, lsposedLiteral(sources))
    val detailCopy = if (verdict.trusted) {
        baseCopy
    } else {
        lsposedText(LSPosedCopyKey.SD_ORACLE_LOWER_CONFIDENCE, baseCopy)
    }
    return LSPosedSignal(
        id = id,
        probe = LSPosedProbe.DIRTY_POLICY,
        label = label,
        value = "Allowed",
        group = LSPosedSignalGroup.POLICY,
        severity = if (verdict.trusted) severity else LSPosedSignalSeverity.WARNING,
        detail = if (verdict.trusted) {
            detail
        } else {
            "$detail The oracle failed its own controls, so this is lower-confidence evidence."
        },
    ).localized(labelKey, value = lsposedText(LSPosedCopyKey.SV_ALLOWED), detail = detailCopy)
}
