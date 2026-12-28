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
            rawBody(native.collection.explain("Native process-side probes did not run"))
        native.trickyStoreDetected -> {
            var result = joinCopy(
                nativeMethodSummaryCopy(artifacts),
                rawBody(native.trickyStoreTimerSource),
                rawBody(native.trickyStoreAffinityStatus),
            )
            nativeTimingStatsSummary(artifacts)?.let { result = newlineCopy(result, it) }
            native.trickyStoreDetails
                .takeUnless { it == "Native probe unavailable" }
                ?.takeIf { it.isNotBlank() }
                ?.let { result = newlineCopy(result, it) }
            result
        }
        native.trickyStoreDetails != "Native probe unavailable" &&
            !hasNativeReviewSignalsCopy(artifacts) &&
            !native.leafDerPrimaryDetected -> {
            var result: TeeText = rawBody(native.trickyStoreDetails)
            nativeTimingStatsSummary(artifacts)?.let { result = newlineCopy(result, it) }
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
