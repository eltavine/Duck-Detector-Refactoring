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

package com.eltavine.duckdetector.features.lsposed.data.repository

import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethod
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodOutcome
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedMethodResult
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStartupIo
import com.eltavine.duckdetector.features.lsposed.domain.StartupIoState
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.copy.localized
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText
import java.util.Locale

private fun LSPosedStartupIo.details() = buildString {
    if (!supported) {
        append("Reviewed for Android 15, ARM64, kernel 6.6 and a default Application only.")
        return@buildString
    }
    error?.let { appendLine(it) }
    pairs.forEachIndexed { index, pair ->
        appendLine("Pair ${index + 1} · ordinary − isolated")
        appendLine("syscr  ${pair.ordinary.syscr} − ${pair.isolated.syscr} = ${pair.readDelta}")
        appendLine("syscw  ${pair.ordinary.syscw} − ${pair.isolated.syscw} = ${pair.writeDelta}")
    }
    medianWriteDelta?.let { appendLine("Median paired Δsyscw $it") }
    val normal = reference
    val result = comparison
    when {
        state == StartupIoState.UNAVAILABLE -> append("Incomplete or invalid data. No rank score.")
        normal == null || result == null -> append("No matching LSPosed-disabled calibration. No rank score.")
        else -> {
            appendLine("${normal.name} · ${normal.size} measured role differences")
            appendLine("Projected ordinary syscw · Q1 ${result.firstQuartile}, median ${result.median}, " +
                "Q3 ${result.thirdQuartile}, upper fence ${result.upperFence}")
            appendLine("Projected maximum ${result.projectedMaximum} · review above ${result.reviewBoundary}")
            appendLine("Higher ${result.wins}/${result.comparisons}, ties ${result.ties}, " +
                "rank score ${String.format(Locale.ROOT, "%.3f", result.superiority)}")
            append("Each ordinary count must exceed all projections and Q3 + 1.5 × IQR. " +
                "Projections reuse this scan’s isolated counts. The score describes rank separation. " +
                "Reads are diagnostic only.")
        }
    }
}

private fun LSPosedStartupIo.detailsCopy(): LSPosedText {
    if (!supported) return lsposedText(LSPosedRuntimeCopyKey.RT_STARTUP_UNSUPPORTED)
    val pairLines = pairs.joinToString("\n") { pair ->
        "syscr  ${pair.ordinary.syscr} − ${pair.isolated.syscr} = ${pair.readDelta}\n" +
            "syscw  ${pair.ordinary.syscw} − ${pair.isolated.syscw} = ${pair.writeDelta}"
    }
    val counters = lsposedText(
        LSPosedRuntimeCopyKey.RT_STARTUP_COUNTERS,
        lsposedLiteral(pairs.size.toString()),
        lsposedLiteral(pairLines),
    )
    val median = medianWriteDelta?.let {
        lsposedText(LSPosedRuntimeCopyKey.RT_STARTUP_MEDIAN, lsposedLiteral(it.toString()))
    } ?: lsposedLiteral("")
    val normal = reference
    val result = comparison
    val tail = when {
        state == StartupIoState.UNAVAILABLE ->
            lsposedText(LSPosedRuntimeCopyKey.RT_STARTUP_INCOMPLETE)
        normal == null || result == null ->
            lsposedText(LSPosedRuntimeCopyKey.RT_STARTUP_NO_REFERENCE)
        else -> lsposedText(
            LSPosedRuntimeCopyKey.RT_STARTUP_SCORE,
            lsposedLiteral(normal.name),
            lsposedLiteral(normal.size.toString()),
            lsposedLiteral(result.firstQuartile.toString()),
            lsposedLiteral(result.median.toString()),
            lsposedLiteral(result.thirdQuartile.toString()),
            lsposedLiteral(result.upperFence.toString()),
            lsposedLiteral(result.projectedMaximum.toString()),
            lsposedLiteral(result.reviewBoundary.toString()),
            lsposedLiteral(result.wins.toString()),
            lsposedLiteral(result.comparisons.toString()),
            lsposedLiteral(result.ties.toString()),
            lsposedLiteral(String.format(Locale.ROOT, "%.3f", result.superiority)),
            lsposedText(LSPosedRuntimeCopyKey.RT_STARTUP_CLOSING_NOTE),
        )
    }
    return lsposedText(
        LSPosedRuntimeCopyKey.RT_STARTUP_DETAIL,
        error?.let { lsposedLiteral("$it\n") } ?: lsposedLiteral(""),
        counters,
        median,
        tail,
    )
}

internal fun LSPosedStartupIo.signal(): LSPosedSignal? = if (state != StartupIoState.REVIEW) null else LSPosedSignal(
    id = "lsposed_startup_io",
    probe = LSPosedProbe.STARTUP_IO,
    label = LSPosedMethod.STARTUP_IO.label,
    value = "Δsyscw " + pairs.joinToString { it.writeDelta.toString() },
    group = LSPosedSignalGroup.RUNTIME,
    severity = LSPosedSignalSeverity.WARNING,
    detail = details(),
).localized(
    label = lsposedText(LSPosedCopyKey.ML_STARTUP_IO),
    value = lsposedText(
        LSPosedRuntimeCopyKey.RT_STARTUP_SIGNAL_VALUE,
        lsposedLiteral(pairs.joinToString { it.writeDelta.toString() }),
    ),
    detail = detailsCopy(),
)

internal fun LSPosedStartupIo.method(): LSPosedMethodResult {
    val (summary, outcome) = when (state) {
        StartupIoState.UNSUPPORTED -> "Unsupported" to LSPosedMethodOutcome.SUPPORT
        StartupIoState.UNAVAILABLE -> "Unavailable" to LSPosedMethodOutcome.SUPPORT
        StartupIoState.INCONCLUSIVE ->
            (if (reference == null) "No matched reference" else "Inconclusive") to LSPosedMethodOutcome.SUPPORT
        StartupIoState.NO_MATCH -> "No match" to LSPosedMethodOutcome.INFO
        StartupIoState.REVIEW -> "Repeated write gap" to LSPosedMethodOutcome.WARNING
    }
    val summaryCopy = when (state) {
        StartupIoState.UNSUPPORTED -> lsposedText(LSPosedRuntimeCopyKey.RT_STARTUP_UNSUPPORTED_SUMMARY)
        StartupIoState.UNAVAILABLE -> lsposedText(LSPosedRuntimeCopyKey.RT_STARTUP_UNAVAILABLE_SUMMARY)
        StartupIoState.INCONCLUSIVE -> lsposedText(
            if (reference == null) LSPosedRuntimeCopyKey.RT_STARTUP_NO_MATCH_REFERENCE_SUMMARY
            else LSPosedRuntimeCopyKey.RT_STARTUP_INCONCLUSIVE_SUMMARY,
        )
        StartupIoState.NO_MATCH -> lsposedText(LSPosedRuntimeCopyKey.RT_STARTUP_NO_MATCH_SUMMARY)
        StartupIoState.REVIEW -> lsposedText(LSPosedRuntimeCopyKey.RT_STARTUP_REVIEW_SUMMARY)
    }
    return LSPosedMethod.STARTUP_IO.result(
        summary = summary,
        summaryCopy = summaryCopy,
        outcome = outcome,
        detail = details(),
        detailCopy = detailsCopy(),
    )
}
