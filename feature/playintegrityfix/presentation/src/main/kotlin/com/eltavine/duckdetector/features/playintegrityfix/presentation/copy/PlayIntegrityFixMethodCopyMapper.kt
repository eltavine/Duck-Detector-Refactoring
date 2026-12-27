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

package com.eltavine.duckdetector.features.playintegrityfix.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixMethodKind
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixMethodResult
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixReport
import com.eltavine.duckdetector.features.playintegrityfix.domain.PlayIntegrityFixStage
import com.eltavine.duckdetector.features.playintegrityfix.presentation.model.PlayIntegrityFixDetailRowCopy

internal object PlayIntegrityFixMethodCopyMapper {

    fun map(report: PlayIntegrityFixReport): List<PlayIntegrityFixDetailRowCopy> {
        return when (report.stage) {
            PlayIntegrityFixStage.LOADING -> placeholderRows(
                status = DetectorStatus.info(InfoKind.SUPPORT),
                value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_PENDING),
            )

            PlayIntegrityFixStage.FAILED -> placeholderRows(
                status = DetectorStatus.info(InfoKind.ERROR),
                value = UiText.Message(PlayIntegrityFixCopyKey.VALUE_FAILED),
            )

            PlayIntegrityFixStage.READY -> report.methods.map { result -> methodRow(report, result) }
        }
    }

    private fun placeholderRows(
        status: DetectorStatus,
        value: UiText,
    ): List<PlayIntegrityFixDetailRowCopy> {
        return PlayIntegrityFixMethodKind.entries.map { kind ->
            placeholderCopyRow(
                label = UiText.Message(labelKey(kind)),
                value = value,
                status = status,
                monospace = true,
            )
        }
    }

    private fun methodRow(
        report: PlayIntegrityFixReport,
        result: PlayIntegrityFixMethodResult,
    ): PlayIntegrityFixDetailRowCopy {
        val kind = result.kind
        return PlayIntegrityFixDetailRowCopy(
            label = if (kind == null) {
                UiText.Literal(result.label)
            } else {
                UiText.Message(labelKey(kind))
            },
            value = summary(report, kind, result.summary),
            status = methodCopyStatus(result.outcome),
            detail = listOf(
                if (kind == null) {
                    UiText.Literal(result.detail)
                } else {
                    UiText.Message(detailKey(kind))
                },
            ),
            detailMonospace = true,
        )
    }

    private fun summary(
        report: PlayIntegrityFixReport,
        kind: PlayIntegrityFixMethodKind?,
        fallback: String,
    ): UiText {
        return when (kind) {
            null -> UiText.Literal(fallback)
            PlayIntegrityFixMethodKind.REFLECTION_API ->
                hitSummary(report.reflectionHitCount) ?: UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE)

            PlayIntegrityFixMethodKind.GETPROP_SNAPSHOT ->
                hitSummary(report.getpropHitCount) ?: UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE)

            PlayIntegrityFixMethodKind.JVM_FALLBACK ->
                fallbackPlural(report.jvmHitCount)
                    ?: UiText.Message(PlayIntegrityFixCopyKey.VALUE_NOT_NEEDED)

            PlayIntegrityFixMethodKind.NATIVE_LIBC_PROPS -> when {
                report.nativePropertyHitCount > 0 ->
                    hitSummary(report.nativePropertyHitCount) ?: UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE)

                report.nativeAvailable -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_CLEAN)
                else -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE)
            }

            PlayIntegrityFixMethodKind.NATIVE_MAPS -> when {
                report.nativeTraceCount > 0 -> tracePlural(report.nativeTraceCount)
                report.nativeAvailable -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_CLEAN)
                else -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE)
            }

            PlayIntegrityFixMethodKind.PROPERTY_CATALOG -> when {
                report.propertySignals.isNotEmpty() ->
                    hitSummary(report.propertySignals.size) ?: UiText.Message(PlayIntegrityFixCopyKey.VALUE_UNAVAILABLE)

                else -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_CLEAN)
            }

            PlayIntegrityFixMethodKind.SOURCE_CONSISTENCY -> when {
                report.consistencySignals.isNotEmpty() -> mismatchPlural(report.consistencySignals.size)
                report.nativeAvailable -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_ALIGNED)
                else -> UiText.Message(PlayIntegrityFixCopyKey.VALUE_PARTIAL)
            }
        }
    }

    private fun hitSummary(count: Int): UiText? {
        if (count <= 0) return null
        return UiText.Plural(
            key = PlayIntegrityFixCopyKey.METHOD_SUMMARY_HITS,
            count = count.toLong(),
            args = listOf(TextArg.Count(count.toLong())),
        )
    }

    private fun fallbackPlural(count: Int): UiText? {
        if (count <= 0) return null
        return UiText.Plural(
            key = PlayIntegrityFixCopyKey.METHOD_SUMMARY_FALLBACKS,
            count = count.toLong(),
            args = listOf(TextArg.Count(count.toLong())),
        )
    }

    private fun tracePlural(count: Int): UiText {
        return UiText.Plural(
            key = PlayIntegrityFixCopyKey.METHOD_SUMMARY_TRACES,
            count = count.toLong(),
            args = listOf(TextArg.Count(count.toLong())),
        )
    }

    private fun mismatchPlural(count: Int): UiText {
        return UiText.Plural(
            key = PlayIntegrityFixCopyKey.METHOD_SUMMARY_MISMATCHES,
            count = count.toLong(),
            args = listOf(TextArg.Count(count.toLong())),
        )
    }

    private fun labelKey(kind: PlayIntegrityFixMethodKind): PlayIntegrityFixCopyKey {
        return when (kind) {
            PlayIntegrityFixMethodKind.REFLECTION_API -> PlayIntegrityFixCopyKey.METHOD_REFLECTION_API
            PlayIntegrityFixMethodKind.GETPROP_SNAPSHOT -> PlayIntegrityFixCopyKey.METHOD_GETPROP_SNAPSHOT
            PlayIntegrityFixMethodKind.JVM_FALLBACK -> PlayIntegrityFixCopyKey.METHOD_JVM_FALLBACK
            PlayIntegrityFixMethodKind.NATIVE_LIBC_PROPS -> PlayIntegrityFixCopyKey.METHOD_NATIVE_LIBC_PROPS
            PlayIntegrityFixMethodKind.NATIVE_MAPS -> PlayIntegrityFixCopyKey.METHOD_NATIVE_MAPS
            PlayIntegrityFixMethodKind.PROPERTY_CATALOG -> PlayIntegrityFixCopyKey.METHOD_PROPERTY_CATALOG
            PlayIntegrityFixMethodKind.SOURCE_CONSISTENCY -> PlayIntegrityFixCopyKey.METHOD_SOURCE_CONSISTENCY
        }
    }

    private fun detailKey(kind: PlayIntegrityFixMethodKind): PlayIntegrityFixCopyKey {
        return when (kind) {
            PlayIntegrityFixMethodKind.REFLECTION_API -> PlayIntegrityFixCopyKey.DETAIL_METHOD_REFLECTION_API
            PlayIntegrityFixMethodKind.GETPROP_SNAPSHOT -> PlayIntegrityFixCopyKey.DETAIL_METHOD_GETPROP_SNAPSHOT
            PlayIntegrityFixMethodKind.JVM_FALLBACK -> PlayIntegrityFixCopyKey.DETAIL_METHOD_JVM_FALLBACK
            PlayIntegrityFixMethodKind.NATIVE_LIBC_PROPS -> PlayIntegrityFixCopyKey.DETAIL_METHOD_NATIVE_LIBC_PROPS
            PlayIntegrityFixMethodKind.NATIVE_MAPS -> PlayIntegrityFixCopyKey.DETAIL_METHOD_NATIVE_MAPS
            PlayIntegrityFixMethodKind.PROPERTY_CATALOG -> PlayIntegrityFixCopyKey.DETAIL_METHOD_PROPERTY_CATALOG
            PlayIntegrityFixMethodKind.SOURCE_CONSISTENCY -> PlayIntegrityFixCopyKey.DETAIL_METHOD_SOURCE_CONSISTENCY
        }
    }
}
