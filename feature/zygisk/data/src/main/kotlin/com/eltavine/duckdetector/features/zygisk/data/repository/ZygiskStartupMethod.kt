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

package com.eltavine.duckdetector.features.zygisk.data.repository

import com.eltavine.duckdetector.features.zygisk.domain.ProviderContext
import com.eltavine.duckdetector.features.zygisk.domain.StartupIoState
import com.eltavine.duckdetector.features.zygisk.domain.StartupReading
import com.eltavine.duckdetector.features.zygisk.domain.WriteComparison
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethod
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodOutcome
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodResult
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskProviderObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignal
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalGroup
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSeverity
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupIo
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSemantic
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskMethodSummaryKey
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskSignalSemantic
import com.eltavine.duckdetector.features.zygisk.domain.candidate
import java.util.Locale

internal fun ZygiskStartupIo.method(configuration: ZygiskProviderObservation): ZygiskMethodResult {
    val candidate = candidate(configuration)
    val summary = when (state) {
        StartupIoState.UNSUPPORTED -> "Unsupported"
        StartupIoState.UNAVAILABLE -> "Unavailable"
        StartupIoState.UNCALIBRATED -> "No matching reference"
        StartupIoState.INCONCLUSIVE -> "Inconclusive"
        StartupIoState.NO_MATCH -> "No match"
        StartupIoState.NAME_RESPONSE -> "Name-dependent writes"
        StartupIoState.SHORT_WRITES -> "Excess short writes"
    }
    val outcome = when {
        hasEvidence -> ZygiskMethodOutcome.WARNING
        state == StartupIoState.NO_MATCH -> ZygiskMethodOutcome.CLEAN
        else -> ZygiskMethodOutcome.SUPPORT
    }
    val detail = buildString {
        if (state == StartupIoState.UNSUPPORTED) {
            append("Requires Android 15 ARM64, kernel 6.6 and the default Application.")
            return@buildString
        }
        if (state == StartupIoState.UNAVAILABLE) appendLine(error ?: "Missing or invalid startup measurements.")
        if (state == StartupIoState.UNCALIBRATED) appendLine("No non-debuggable image and kernel calibration.")
        appendLine("Each row shows syscr / syscw / wchar / name bytes / (wchar − 8 × syscw).")
        pairs.forEachIndexed { i, pair ->
            appendLine("${i + 1} · ordinary ${pair.ordinary.row()} · isolated ${pair.isolated.row()}")
        }
        if (steps.isNotEmpty()) {
            appendLine("Isolated Δname / Δresidual by length · " +
                steps.joinToString { "${it.extraNameBytes} / ${it.extraResidual}" })
        }
        referenceName?.let { appendLine(it) }
        ordinaryComparison?.let { appendLine("Ordinary · ${it.row()}") }
        isolatedComparison?.let { appendLine("Isolated · ${it.row()}") }
        if (ordinaryComparison != null && isolatedComparison != null) {
            appendLine("Each role must exceed its own reference maximum plus the other role’s " +
                "median absolute deviation on all three starts.")
            appendLine("Ordinary residuals must stay constant. Isolated changes must follow name bytes " +
                "or stay flat below every isolated control.")
        }
        if (hasEvidence) {
            appendLine(
                if (candidate == null) configuration.context.missingHintReason()
                else "Provider hint combines the live pattern with bridge or policy evidence.",
            )
            append("Startup code can mimic this pattern. Ranks describe separation. They do not prove injection or identity.")
        }
    }.trimEnd()
    return ZygiskMethodResult(
        ZygiskMethod.PROVIDER_STARTUP_IO,
        candidate?.let { "$summary · ${it.label} hint" } ?: summary,
        outcome,
        detail,
        copySemantic = ZygiskMethodSemantic.ProviderStartupIo(
            state = state,
            candidate = candidate,
            configuration = configuration,
            io = this,
        ),
    )
}

internal fun ZygiskMethodResult.startupSignal(): ZygiskSignal? {
    if (outcome != ZygiskMethodOutcome.WARNING) return null
    val semantic = copySemantic as? ZygiskMethodSemantic.ProviderStartupIo ?: return null
    return ZygiskSignal(
        id = "zygisk_provider_startup_io",
        label = method.label,
        value = summary,
        group = ZygiskSignalGroup.CROSS_PROCESS,
        severity = ZygiskSignalSeverity.WARNING,
        detail = "Both roles exceeded the control boundaries on all three starts. " +
            "See the startup method for raw counters and attribution limits.",
        direct = false,
        copySemantic = ZygiskSignalSemantic.StartupIo(semantic.state, semantic.candidate),
    )
}

private fun StartupReading.row() = "$reads / $writes / ${writtenBytes ?: "?"} / $nameBytes / ${residual ?: "?"}"

private fun WriteComparison.row() =
    "writes $range, residuals $residuals, " +
        "opposite MAD $oppositeMad, boundary $boundary, rank ${String.format(Locale.ROOT, "%.3f", rank)} " +
        "($wins wins, $ties ties in $comparisons), within matched controls = $withinControls"

private fun ProviderContext.missingHintReason(): String = when (this) {
    ProviderContext.NOT_REQUESTED -> "Provider configuration was not requested."
    ProviderContext.INCOMPLETE -> "Bridge or policy coverage was incomplete."
    ProviderContext.CONFLICT -> "Policy decisions disagreed."
    ProviderContext.MULTIPLE -> "Multiple provider configurations matched."
    ProviderContext.NONE -> "No provider configuration matched."
    else -> "The configuration is inconsistent with the observed startup pattern."
}
