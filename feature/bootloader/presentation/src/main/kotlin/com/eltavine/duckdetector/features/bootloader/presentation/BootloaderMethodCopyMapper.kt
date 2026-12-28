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

package com.eltavine.duckdetector.features.bootloader.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderEvidenceMode
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodOutcome
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodResult
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderReport
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderStage
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderDetailRowCopy

/** Maps typed Bootloader method results to localized copy descriptors. */

internal fun buildMethodRows(report: BootloaderReport): List<BootloaderDetailRowCopy> {
    val labels = BootloaderMethodKind.entries.map(::methodLabel)
    return when (report.stage) {
        BootloaderStage.LOADING -> placeholderRows(
            labels,
            UiText.Message(BootloaderCopyKey.VALUE_PENDING),
            DetectorStatus.info(InfoKind.SUPPORT),
        )

        BootloaderStage.FAILED -> placeholderRows(
            labels,
            UiText.Message(BootloaderCopyKey.VALUE_FAILED),
            DetectorStatus.info(InfoKind.ERROR),
        )

        BootloaderStage.READY -> report.methods.map { result ->
            val kind = result.kind
            BootloaderDetailRowCopy(
                label = kind?.let(::methodLabel) ?: UiText.Literal(result.label),
                value = kind?.let { methodSummary(report, it, result) }
                    ?: UiText.Literal(result.summary),
                status = methodStatus(result),
                detail = methodDetail(kind, result),
                detailMonospace = true,
            )
        }
    }
}

internal fun methodLabel(kind: BootloaderMethodKind): UiText {
    val key = when (kind) {
        BootloaderMethodKind.KEY_ATTESTATION -> BootloaderCopyKey.ROW_KEY_ATTESTATION
        BootloaderMethodKind.CERTIFICATE_TRUST -> BootloaderCopyKey.METHOD_CERTIFICATE_TRUST
        BootloaderMethodKind.BOOT_CONSISTENCY -> BootloaderCopyKey.METHOD_BOOT_CONSISTENCY
        BootloaderMethodKind.PROPERTY_CATALOG -> BootloaderCopyKey.METHOD_PROPERTY_CATALOG
        BootloaderMethodKind.REFLECTION_API -> BootloaderCopyKey.METHOD_REFLECTION_API
        BootloaderMethodKind.GETPROP_SNAPSHOT -> BootloaderCopyKey.METHOD_GETPROP_SNAPSHOT
        BootloaderMethodKind.NATIVE_LIBC -> BootloaderCopyKey.METHOD_NATIVE_LIBC
        BootloaderMethodKind.RAW_BOOT_PARAMS -> BootloaderCopyKey.METHOD_RAW_BOOT_PARAMS
        BootloaderMethodKind.SOURCE_CONSISTENCY -> BootloaderCopyKey.METHOD_SOURCE_CONSISTENCY
        BootloaderMethodKind.CROSS_CHECK_RULES -> BootloaderCopyKey.METHOD_CROSS_CHECK_RULES
        BootloaderMethodKind.WIDEVINE_CREDENTIAL -> BootloaderCopyKey.ROW_WIDEVINE_CREDENTIAL
    }
    return UiText.Message(key)
}

internal fun methodSummary(
    report: BootloaderReport,
    kind: BootloaderMethodKind,
    result: BootloaderMethodResult,
): UiText {
    return when (kind) {
        BootloaderMethodKind.KEY_ATTESTATION -> when {
            report.attestationAvailable -> tierValue(report.tier)
            result.outcome == BootloaderMethodOutcome.DANGER ->
                UiText.Message(BootloaderCopyKey.VALUE_FAILED)

            report.evidenceMode == BootloaderEvidenceMode.PROPERTIES_ONLY ->
                UiText.Message(BootloaderCopyKey.VALUE_FALLBACK_ONLY)

            else -> UiText.Message(BootloaderCopyKey.VALUE_UNAVAILABLE)
        }

        BootloaderMethodKind.CERTIFICATE_TRUST -> when {
            report.attestationChainLength == 0 ->
                UiText.Message(BootloaderCopyKey.VALUE_NO_CHAIN)

            !report.certificateChainValid -> UiText.Message(BootloaderCopyKey.VALUE_INVALID)
            else -> trustRowValue(report.trustRoot)
        }

        BootloaderMethodKind.BOOT_CONSISTENCY -> when (result.outcome) {
            BootloaderMethodOutcome.DANGER -> UiText.Message(BootloaderCopyKey.VALUE_ANOMALY)
            BootloaderMethodOutcome.CLEAN -> UiText.Message(BootloaderCopyKey.VALUE_ALIGNED)
            BootloaderMethodOutcome.SUPPORT -> UiText.Message(BootloaderCopyKey.VALUE_NOT_COMPARED)
            BootloaderMethodOutcome.WARNING -> UiText.Literal(result.summary)
        }

        BootloaderMethodKind.PROPERTY_CATALOG -> {
            val count = result.count
            val total = result.total
            if (count != null && total != null) {
                UiText.Message(
                    key = BootloaderCopyKey.SUMMARY_CATALOG_OBSERVED,
                    args = listOf(TextArg.Count(count.toLong()), TextArg.Count(total.toLong())),
                )
            } else {
                UiText.Literal(result.summary)
            }
        }

        BootloaderMethodKind.REFLECTION_API,
        BootloaderMethodKind.GETPROP_SNAPSHOT,
        BootloaderMethodKind.NATIVE_LIBC,
        BootloaderMethodKind.RAW_BOOT_PARAMS,
        -> if (result.outcome == BootloaderMethodOutcome.SUPPORT) {
            UiText.Message(BootloaderCopyKey.VALUE_UNAVAILABLE)
        } else {
            result.count?.let { count ->
                UiText.Message(
                    key = BootloaderCopyKey.SUMMARY_HITS,
                    args = listOf(TextArg.Count(count.toLong())),
                )
            } ?: UiText.Literal(result.summary)
        }

        BootloaderMethodKind.SOURCE_CONSISTENCY,
        BootloaderMethodKind.CROSS_CHECK_RULES,
        -> if (result.outcome == BootloaderMethodOutcome.CLEAN) {
            UiText.Message(BootloaderCopyKey.VALUE_ALIGNED)
        } else {
            result.count?.let { count ->
                val key = if (kind == BootloaderMethodKind.SOURCE_CONSISTENCY) {
                    BootloaderCopyKey.SUMMARY_MISMATCHES
                } else {
                    BootloaderCopyKey.SUMMARY_FINDINGS
                }
                UiText.Message(key, args = listOf(TextArg.Count(count.toLong())))
            } ?: UiText.Literal(result.summary)
        }

        BootloaderMethodKind.WIDEVINE_CREDENTIAL -> when (result.outcome) {
            BootloaderMethodOutcome.CLEAN -> UiText.Message(BootloaderCopyKey.VALUE_CONSISTENT)
            BootloaderMethodOutcome.WARNING -> UiText.Message(BootloaderCopyKey.VALUE_NEEDS_REVIEW)
            BootloaderMethodOutcome.SUPPORT -> UiText.Message(BootloaderCopyKey.VALUE_PARTIAL)
            BootloaderMethodOutcome.DANGER -> UiText.Message(BootloaderCopyKey.VALUE_FAILED)
        }
    }
}

internal fun methodDetail(
    kind: BootloaderMethodKind?,
    result: BootloaderMethodResult,
): UiText? {
    val detail = result.detail ?: return null
    result.detailSpec?.let { return renderBootloaderCopy(it) }
    val key = when (kind) {
        BootloaderMethodKind.PROPERTY_CATALOG -> BootloaderCopyKey.DETAIL_METHOD_PROPERTY_CATALOG
        BootloaderMethodKind.REFLECTION_API -> BootloaderCopyKey.DETAIL_METHOD_REFLECTION_API
        BootloaderMethodKind.GETPROP_SNAPSHOT -> BootloaderCopyKey.DETAIL_METHOD_GETPROP_SNAPSHOT
        BootloaderMethodKind.NATIVE_LIBC -> BootloaderCopyKey.DETAIL_METHOD_NATIVE_LIBC
        BootloaderMethodKind.RAW_BOOT_PARAMS -> BootloaderCopyKey.DETAIL_METHOD_RAW_BOOT_PARAMS
        BootloaderMethodKind.SOURCE_CONSISTENCY -> BootloaderCopyKey.DETAIL_METHOD_SOURCE_CONSISTENCY
        BootloaderMethodKind.CROSS_CHECK_RULES -> BootloaderCopyKey.DETAIL_METHOD_CROSS_CHECK_RULES
        else -> return UiText.Literal(detail)
    }
    return UiText.Message(key)
}

internal fun methodStatus(result: BootloaderMethodResult): DetectorStatus {
    return when (result.outcome) {
        BootloaderMethodOutcome.CLEAN -> DetectorStatus.allClear()
        BootloaderMethodOutcome.WARNING -> DetectorStatus.warning()
        BootloaderMethodOutcome.DANGER -> DetectorStatus.danger()
        BootloaderMethodOutcome.SUPPORT -> DetectorStatus.info(InfoKind.SUPPORT)
    }
}
