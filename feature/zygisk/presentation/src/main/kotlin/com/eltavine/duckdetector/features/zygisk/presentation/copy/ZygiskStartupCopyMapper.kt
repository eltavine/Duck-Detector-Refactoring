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

package com.eltavine.duckdetector.features.zygisk.presentation.copy

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.zygisk.domain.ProviderFamily
import com.eltavine.duckdetector.features.zygisk.domain.StartupIoState
import com.eltavine.duckdetector.features.zygisk.domain.StartupReading
import com.eltavine.duckdetector.features.zygisk.domain.WriteComparison
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskProviderObservation
import com.eltavine.duckdetector.features.zygisk.domain.ZygiskStartupIo
import com.eltavine.duckdetector.features.zygisk.domain.candidate
import java.util.Locale

internal class ZygiskStartupCopyMapper {
    fun summary(io: ZygiskStartupIo, candidate: ProviderFamily?): UiText =
        summary(io.state, candidate)

    fun summary(state: StartupIoState, candidate: ProviderFamily?): UiText {
        val base = when (state) {
            StartupIoState.UNSUPPORTED -> text(ZygiskCopyKey.METHOD_SUMMARY_UNSUPPORTED)
            StartupIoState.UNAVAILABLE -> text(ZygiskCopyKey.METHOD_SUMMARY_UNAVAILABLE)
            StartupIoState.UNCALIBRATED -> text(ZygiskCopyKey.METHOD_SUMMARY_UNCALIBRATED)
            StartupIoState.INCONCLUSIVE -> text(ZygiskCopyKey.METHOD_SUMMARY_INCONCLUSIVE)
            StartupIoState.NO_MATCH -> text(ZygiskCopyKey.METHOD_SUMMARY_NO_MATCH)
            StartupIoState.NAME_RESPONSE -> text(ZygiskCopyKey.METHOD_SUMMARY_NAME_RESPONSE)
            StartupIoState.SHORT_WRITES -> text(ZygiskCopyKey.METHOD_SUMMARY_SHORT_WRITES)
        }
        if (candidate == null) return base
        return text(
            ZygiskCopyKey.METHOD_SUMMARY_STARTUP_WITH_HINT,
            nested(base),
            nested(providerFamilyText(candidate)),
        )
    }

    fun detailLines(
        io: ZygiskStartupIo,
        state: StartupIoState,
        configuration: ZygiskProviderObservation,
    ): List<UiText> = buildList {
        if (state == StartupIoState.UNSUPPORTED) {
            add(text(ZygiskCopyKey.METHOD_DETAIL_STARTUP_UNSUPPORTED))
            return@buildList
        }
        if (state == StartupIoState.UNAVAILABLE) {
            add(io.error?.let { literal(it) } ?: text(ZygiskCopyKey.METHOD_DETAIL_STARTUP_UNAVAILABLE_FALLBACK))
        }
        if (state == StartupIoState.UNCALIBRATED) {
            add(text(ZygiskCopyKey.METHOD_DETAIL_STARTUP_UNCALIBRATED))
        }
        add(text(ZygiskCopyKey.METHOD_DETAIL_STARTUP_READING_HEADER))
        io.pairs.forEachIndexed { index, pair ->
            add(
                text(
                    ZygiskCopyKey.METHOD_DETAIL_STARTUP_PAIR_ROW,
                    count(index + 1),
                    raw(readingText(pair.ordinary)),
                    raw(readingText(pair.isolated)),
                ),
            )
        }
        if (io.steps.isNotEmpty()) {
            val steps = io.steps.joinToString { "${it.extraNameBytes} / ${it.extraResidual}" }
            add(text(ZygiskCopyKey.METHOD_DETAIL_STARTUP_STEPS_ROW, raw(steps)))
        }
        io.referenceName?.let { add(literal(it)) }
        io.ordinaryComparison?.let {
            add(text(ZygiskCopyKey.METHOD_DETAIL_STARTUP_COMPARISON_ORDINARY, nested(comparison(it))))
        }
        io.isolatedComparison?.let {
            add(text(ZygiskCopyKey.METHOD_DETAIL_STARTUP_COMPARISON_ISOLATED, nested(comparison(it))))
        }
        if (io.ordinaryComparison != null && io.isolatedComparison != null) {
            add(text(ZygiskCopyKey.METHOD_DETAIL_STARTUP_CRITERIA_1))
            add(text(ZygiskCopyKey.METHOD_DETAIL_STARTUP_CRITERIA_2))
        }
        if (io.hasEvidence) {
            val candidate = io.candidate(configuration)
            add(if (candidate == null) missingHintReason(configuration.context) else text(ZygiskCopyKey.HINT_COMBINED))
            add(text(ZygiskCopyKey.METHOD_DETAIL_STARTUP_GUARD))
        }
    }

    private fun readingText(reading: StartupReading): String =
        "${reading.reads} / ${reading.writes} / ${reading.writtenBytes ?: "?"} / " +
            "${reading.nameBytes} / ${reading.residual ?: "?"}"

    private fun comparison(comparison: WriteComparison): UiText = text(
        ZygiskCopyKey.METHOD_DETAIL_STARTUP_COMPARISON_ROW,
        raw(comparison.range.toString()),
        raw(comparison.residuals.toString()),
        count(comparison.oppositeMad),
        count(comparison.boundary),
        raw(String.format(Locale.ROOT, "%.3f", comparison.rank)),
        count(comparison.wins),
        count(comparison.ties),
        count(comparison.comparisons),
        nested(flagText(comparison.withinControls)),
    )
}
