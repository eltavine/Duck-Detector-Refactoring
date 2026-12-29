/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.core.native.NativeCollectionStatus
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCheckValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText

private fun newlineCopy(base: TeeText, rawLine: String): TeeText =
    copyMessage(TeeCheckValueCopyKey.CHK_NEWLINE, nested(base), rawArg(rawLine))

private fun newlineCopy(base: TeeText, line: TeeText): TeeText =
    copyMessage(TeeCheckValueCopyKey.CHK_NEWLINE, nested(base), nested(line))

private fun prettyNativeMethodCopy(method: String): TeeText = when (method) {
    "MAPS_NAME_HIT" -> copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_MAP_HIT)
    "GOT_HOOK" -> copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_GOT_HOOK)
    "INLINE_HOOK" -> copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_INLINE_HOOK)
    "HONEYPOT" -> copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_HONEYPOT)
    "SYSCALL_MISMATCH" -> copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_SYSCALL_MISMATCH)
    else -> rawBody(method.replace('_', ' ').lowercase())
}

private fun nativeMethodSummaryCopy(artifacts: TeeScanArtifacts): TeeText {
    val labels = artifacts.native.trickyStoreMethods
        .map(::prettyNativeMethodCopy)
        .ifEmpty {
            buildList<TeeText> {
                if (artifacts.native.gotHookDetected) add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_GOT_HOOK))
                if (artifacts.native.inlineHookDetected) add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_INLINE_HOOK))
                if (artifacts.native.honeypotDetected) add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_HONEYPOT))
                if (artifacts.native.syscallMismatchDetected) {
                    add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_SYSCALL_MISMATCH))
                }
            }
        }
    return joinCopy(
        labels.ifEmpty { listOf(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_TRICKYSTORE)) },
    )
}

private fun nativePrimarySignalCopy(artifacts: TeeScanArtifacts): TeeText = when {
    artifacts.native.gotHookDetected -> copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_GOT_HOOK)
    artifacts.native.inlineHookDetected -> copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_INLINE_HOOK)
    artifacts.native.honeypotDetected -> copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_HONEYPOT)
    else -> nativeMethodSummaryCopy(artifacts)
}

private fun nativeReviewSummaryCopy(artifacts: TeeScanArtifacts): TeeText = joinCopy(
    buildList<TeeText> {
        if (artifacts.native.syscallMismatchDetected) {
            add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_SYSCALL_MISMATCH))
        }
        if (artifacts.native.leafDerSecondaryDetected) {
            add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_SECONDARY_DER_HIT))
        }
        if (artifacts.native.tracingDetected) {
            add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_TRACING_ACTIVE))
        }
        if (artifacts.native.suspiciousMappings.isNotEmpty()) {
            add(
                copyMessage(
                    TeeCheckValueCopyKey.CHK_NATIVE_SUSPICIOUS_MAPPINGS,
                    rawArg(artifacts.native.suspiciousMappings.size.toString()),
                ),
            )
        }
    },
)

private fun hasNativeReviewSignalsCopy(artifacts: TeeScanArtifacts): Boolean {
    return artifacts.native.syscallMismatchDetected ||
        artifacts.native.leafDerSecondaryDetected ||
        artifacts.native.tracingDetected ||
        artifacts.native.suspiciousMappings.isNotEmpty()
}

internal fun nativeValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val native = artifacts.native
    return when {
        !native.collection.isTrustworthy ->
            nativeCollectionCopy(native.collection)
        native.trickyStoreDetected -> {
            var result = joinCopy(
                nativeMethodSummaryCopy(artifacts),
                rawBody(native.trickyStoreTimerSource),
                rawBody(native.trickyStoreAffinityStatus),
            )
            nativeTimingStatsSummaryCopy(artifacts)?.let { result = newlineCopy(result, it) }
            native.trickyStoreDetails
                .takeUnless { it == "Native probe unavailable" }
                ?.takeIf { it.isNotBlank() }
                ?.let { result = newlineCopy(result, nativeDetailsCopy(it)) }
            result
        }
        native.trickyStoreDetails != "Native probe unavailable" &&
            !hasNativeReviewSignalsCopy(artifacts) &&
            !native.leafDerPrimaryDetected -> {
            var result: TeeText = nativeDetailsCopy(native.trickyStoreDetails)
            nativeTimingStatsSummaryCopy(artifacts)?.let { result = newlineCopy(result, it) }
            if (native.trickyStoreTimerSource != "unknown") {
                result = newlineCopy(
                    result,
                    joinCopy(
                        rawBody(native.trickyStoreTimerSource),
                        rawBody(native.trickyStoreAffinityStatus),
                    ),
                )
            }
            result
        }
        native.leafDerPrimaryDetected -> copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_PRIMARY_DER_HIT)
        hasNativeReviewSignalsCopy(artifacts) -> {
            val base = nativeReviewSummaryCopy(artifacts)
            if (native.syscallMismatchDetected) {
                newlineCopy(base, copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_SYSCALL_EXPLANATION))
            } else {
                base
            }
        }
        else -> copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_NO_ANOMALY)
    }
}

/**
 * Missing native snapshots keep the shared collection diagnostic as a raw argument after a
 * localized summary sentence; the helper's explanation is evidence, not fixed report prose.
 */
private fun nativeCollectionCopy(collection: NativeCollectionStatus): TeeText {
    val detail = collection.detail.takeIf { it.isNotBlank() }
    return if (detail == null) {
        copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_PROBES_DID_NOT_RUN)
    } else {
        copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_PROBES_DID_NOT_RUN_DETAIL, rawArg(detail))
    }
}

/** The native probe's exact `"clean"` status is a fixed word; other payload text stays raw. */
private fun nativeDetailsCopy(details: String): TeeText =
    if (details == "clean") copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_CLEAN) else rawBody(details)

private fun nativeTimingStatsSummaryCopy(artifacts: TeeScanArtifacts): TeeText? {
    val parts = buildList<TeeText> {
        val suspiciousRuns = artifacts.native.trickyStoreTimingSuspiciousRunCount
        val totalRuns = artifacts.native.trickyStoreTimingRunCount
        if (suspiciousRuns != null && totalRuns != null && totalRuns > 0) {
            add(
                copyMessage(
                    TeeCheckValueCopyKey.CHK_NATIVE_TIMING_SUSPICIOUS_RUNS,
                    rawArg(suspiciousRuns.toString()),
                    rawArg(totalRuns.toString()),
                ),
            )
        }
        artifacts.native.trickyStoreTimingMedianGapNs
            ?.takeIf { it > 0L }
            ?.let {
                add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_TIMING_MEDIAN_GAP, rawArg(formatNanoseconds(it))))
            }
        artifacts.native.trickyStoreTimingGapMadNs
            ?.takeIf { it > 0L }
            ?.let {
                add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_TIMING_GAP_MAD, rawArg(formatNanoseconds(it))))
            }
        artifacts.native.trickyStoreTimingMedianNoiseFloorNs
            ?.takeIf { it > 0L }
            ?.let {
                add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_TIMING_NOISE_FLOOR, rawArg(formatNanoseconds(it))))
            }
        artifacts.native.trickyStoreTimingMedianRatioPercent
            ?.takeIf { it > 0 }
            ?.let {
                add(copyMessage(TeeCheckValueCopyKey.CHK_NATIVE_TIMING_MEDIAN_RATIO, rawArg(formatRatioPercent(it))))
            }
    }
    return parts.takeIf { it.isNotEmpty() }?.let(::joinCopy)
}

internal fun nativeSignalValueCopy(artifacts: TeeScanArtifacts): TeeText {
    if (artifacts.native.trickyStoreDetected) return nativePrimarySignalCopy(artifacts)
    return copyMessage(
        when {
            artifacts.native.leafDerPrimaryDetected -> TeeCheckValueCopyKey.CHK_NATIVE_PRIMARY_DER
            artifacts.native.leafDerSecondaryDetected -> TeeCheckValueCopyKey.CHK_NATIVE_SECONDARY_DER
            artifacts.native.tracingDetected -> TeeCheckValueCopyKey.CHK_NATIVE_TRACING
            artifacts.native.suspiciousMappings.isNotEmpty() -> TeeCheckValueCopyKey.CHK_NATIVE_MAPPINGS
            artifacts.native.syscallMismatchDetected -> TeeCheckValueCopyKey.CHK_NATIVE_SYSCALL_MISMATCH
            else -> TeeCheckValueCopyKey.CHK_NATIVE_REVIEW
        },
    )
}
