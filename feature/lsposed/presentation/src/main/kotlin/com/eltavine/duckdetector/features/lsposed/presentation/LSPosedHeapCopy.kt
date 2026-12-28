/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.lsposed.presentation

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapEvidence
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedLiteral

/** Typed counterpart of [describeHeapSample]; the canonical detail string stays untouched. */
internal fun LSPosedHeapSample.describeHeapSampleCopy(
    labelKey: LSPosedRuntimeCopyKey,
): UiText {
    val base = lsposedText(labelKey)
    val label = if (phase.isEmpty()) base else lsposedText(
        LSPosedRuntimeCopyKey.RT_HEAP_LABEL_PHASE,
        base,
        lsposedLiteral(phase),
    )
    val statusKey = when {
        !captured -> LSPosedRuntimeCopyKey.RT_HEAP_STATUS_NOT_CAPTURED
        !available -> LSPosedRuntimeCopyKey.RT_HEAP_STATUS_INCOMPLETE
        else -> LSPosedRuntimeCopyKey.RT_HEAP_STATUS_CAPTURED
    }
    val coverage = if (!coverageKnown) {
        lsposedLiteral("")
    } else {
        lsposedText(
            LSPosedRuntimeCopyKey.RT_HEAP_COVERAGE,
            lsposedLiteral(readBytes.toString()),
            lsposedLiteral(residentBytes.toString()),
            lsposedLiteral(mappedBytes.toString()),
            lsposedText(
                if (coverageComplete) LSPosedRuntimeCopyKey.RT_HEAP_COVERAGE_COMPLETE
                else LSPosedRuntimeCopyKey.RT_HEAP_COVERAGE_LIMITED,
            ),
            lsposedLiteral(budgetExhausted.toString()),
        )
    }
    val common = arrayOf(
        label,
        lsposedText(statusKey),
        lsposedLiteral(scannedRegions.toString()),
        lsposedLiteral(hitCount.toString()),
        lsposedLiteral(matches.size.toString()),
        coverage,
    )
    if (matches.isEmpty()) {
        return lsposedText(LSPosedRuntimeCopyKey.RT_HEAP_SAMPLE, *common)
    }
    val evidence = matches.withIndex().joinToString("\n") { (index, match) ->
        "#${index + 1} ${match.evidenceFields()}"
    }
    return lsposedText(
        LSPosedRuntimeCopyKey.RT_HEAP_SAMPLE_WITH_EVIDENCE,
        *common,
        lsposedLiteral(evidence),
    )
}

/**
 * Technical field names and values are evidence, not prose. Keeping them verbatim preserves the
 * heap sample for logs/export while the count/status wrapper above follows the active locale.
 */
private fun LSPosedHeapEvidence.evidenceFields(): String = buildString {
    append("token=").append(surroundingToken.orEmpty())
    append(" keyword=").append(keyword)
    append(" identifier=").append(identifier.orEmpty())
    append(" region=").append(region)
    append(" offset=").append(regionOffset)
    append(" phase=").append(phase)
    append(" sample=").append(sample)
    append(" startupArgumentLike=").append(startupArgumentLike)
}
