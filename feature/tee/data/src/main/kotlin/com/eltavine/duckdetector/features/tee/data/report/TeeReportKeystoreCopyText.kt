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

import com.eltavine.duckdetector.features.tee.data.verification.keystore.ImportKeyRetainedAttestationAnomalyKind
import com.eltavine.duckdetector.features.tee.data.verification.keystore.MIN_RATIO_SAMPLE_COUNT
import com.eltavine.duckdetector.features.tee.data.verification.keystore.TIMING_SIDE_CHANNEL_THRESHOLD_RATIO
import com.eltavine.duckdetector.features.tee.data.verification.keystore.timingSideChannelRatio
import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCheckValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCryptoCheckCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSkipDetailCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import java.util.Locale

internal fun notRunCopy(probeError: String?): TeeText =
    probeError?.let { copyMessage(TeeCheckValueCopyKey.CHK_DID_NOT_COMPLETE, rawArg(it)) }
        ?: copyMessage(TeeCheckValueCopyKey.CHK_SKIPPED)

internal fun keyPairValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.pairConsistency
    if (result.signingFailed) {
        return copyMessage(TeeCheckValueCopyKey.CHK_FRESH_KEY_SIGNING_FAILED, rawArg(result.detail))
    }
    if (!result.executed) return notRunCopy(result.probeError)
    val base = copyMessage(
        if (result.keyMatchesCertificate) {
            TeeCheckValueCopyKey.CHK_SIGNATURE_MATCHED_CERTIFICATE
        } else {
            TeeCheckValueCopyKey.CHK_PUBLIC_KEY_MISMATCH
        },
    )
    return result.medianSignMicros?.let { joinCopy(base, rawBody("${it}us")) } ?: base
}

internal fun lifecycleValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.lifecycle
    return when {
        !result.executed -> notRunCopy(result.probeError)
        result.deleteRemovedAlias && result.regeneratedFreshMaterial ->
            copyMessage(TeeCheckValueCopyKey.CHK_DELETE_OK_FRESH)
        else -> copyMessage(TeeCheckValueCopyKey.CHK_DELETE_REGENERATE_CONTRADICTION)
    }
}

private fun authorizationNotCheckedCopy(authorizationChecked: Boolean): TeeText? =
    if (authorizationChecked) {
        null
    } else {
        copyMessage(TeeCheckValueCopyKey.CHK_AUTHORIZATION_CHECKS_NOT_RUN)
    }

internal fun aesGcmValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.aesGcm
    val failures = aesGcmAuthorizationFailures(result)
    return when {
        !result.executed -> notRunCopy(result.probeError)
        !result.roundTripSucceeded -> joinCopy(
            copyMessage(TeeCheckValueCopyKey.CHK_ROUND_TRIP_FAILED),
            result.keyInfoLevel?.let { rawBody(it) },
        )
        failures.isNotEmpty() -> joinCopy(
            copyMessage(TeeCheckValueCopyKey.CHK_AUTH_FAILED),
            rawBody(failures.joinToString("; ")),
        )
        result.insideSecureHardware == true -> joinCopy(
            copyMessage(TeeCheckValueCopyKey.CHK_ROUND_TRIP_OK),
            result.keyInfoLevel?.let { rawBody(it) },
            result.encryptMicros?.let {
                copyMessage(TeeCheckValueCopyKey.CHK_ENCRYPT_MICROS, rawArg("${it}us"))
            },
            authorizationNotCheckedCopy(result.authorizationChecked),
        )
        else -> joinCopy(
            copyMessage(TeeCheckValueCopyKey.CHK_ROUND_TRIP_OK_SOFTWARE),
            result.keyInfoLevel?.let { rawBody(it) },
            authorizationNotCheckedCopy(result.authorizationChecked),
        )
    }
}

internal fun keyMintCryptoValueCopy(artifacts: TeeScanArtifacts): TeeText {
    if (!artifacts.keyMintCapability.executed) return copyMessage(TeeCheckValueCopyKey.CHK_SKIPPED)
    val parts = keyMintCryptoChecks(artifacts).map { check ->
        val name = copyMessage(check.nameKey)
        when {
            !check.executed -> copyMessage(TeeCheckValueCopyKey.CHK_CRYPTO_CHECK_SKIPPED, nested(name))
            check.ok -> copyMessage(TeeCheckValueCopyKey.CHK_CRYPTO_CHECK_OK, nested(name))
            else -> copyMessage(
                TeeCheckValueCopyKey.CHK_CRYPTO_CHECK_FAILED,
                nested(name),
                rawArg(check.detail),
            )
        }
    }
    return joinCopy(parts)
}

internal fun timingValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val median: TeeTextArg = artifacts.timing.medianMicros?.let { rawArg("${it}us") }
        ?: nested(copyMessage(TeeValueCopyKey.VAL_NOT_APPLICABLE))
    return copyMessage(
        if (artifacts.timing.suspicious) {
            TeeCheckValueCopyKey.CHK_TIMING_FAST_STEADY
        } else {
            TeeCheckValueCopyKey.CHK_TIMING_MEDIAN
        },
        median,
    )
}

internal fun timingSideChannelTimerSourceCopy(artifacts: TeeScanArtifacts): TeeText =
    timingSideChannelTimerSourceCopy(artifacts.timingSideChannel.timerSource, artifacts.timingSideChannel.detail)

private fun timingSideChannelTimerSourceCopy(timerSource: String, detail: String): TeeText {
    val normalized = timerSource.lowercase(Locale.US)
    val lowered = detail.lowercase(Locale.US)
    return copyMessage(
        when {
            "cntvct" in normalized || "register" in normalized ->
                TeeCheckValueCopyKey.CHK_SC_TIMER_REGISTER
            "monotonic" in normalized || "nano" in normalized ->
                TeeCheckValueCopyKey.CHK_SC_TIMER_FALLBACK
            "register" in lowered -> TeeCheckValueCopyKey.CHK_SC_TIMER_REGISTER
            "fallback" in lowered -> TeeCheckValueCopyKey.CHK_SC_TIMER_FALLBACK
            else -> TeeCheckValueCopyKey.CHK_SC_TIMER_UNSPECIFIED
        },
    )
}

private fun timingSideChannelAffinityCopy(affinity: String): TeeText =
    if (affinity.isBlank() || affinity == "unknown") {
        copyMessage(TeeCheckValueCopyKey.CHK_SC_AFFINITY_UNKNOWN)
    } else {
        rawBody(affinity)
    }

internal fun timingSideChannelValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.timingSideChannel
    val timerSource = timingSideChannelTimerSourceCopy(artifacts)
    val affinity = timingSideChannelAffinityCopy(result.affinity)
    val thresholdRatio = String.format(Locale.US, "%.1fx", TIMING_SIDE_CHANNEL_THRESHOLD_RATIO)
    val ratio = timingSideChannelRatio(result.avgAttestedMillis, result.avgNonAttestedMillis)
    val ratioLabel = when {
        result.measurementAvailable && !result.ratioEligible ->
            copyMessage(TeeCheckValueCopyKey.CHK_SC_RATIO_SKIPPED_LABEL)
        else -> ratio?.let { rawBody(String.format(Locale.US, "%.3fx", it)) }
            ?: copyMessage(TeeValueCopyKey.VAL_NOT_APPLICABLE)
    }
    timingSideChannelSkipSignature(result)?.let { skip ->
        return joinCopy(timingSideChannelSkipRowCopy(skip), timerSource, affinity)
    }
    val avgAttested = result.avgAttestedMillis?.let { String.format(Locale.US, "%.3fms", it) } ?: "n/a"
    val avgNonAttested = result.avgNonAttestedMillis?.let { String.format(Locale.US, "%.3fms", it) } ?: "n/a"
    val diff = result.diffMillis?.let { String.format(Locale.US, "%.3fms", it) } ?: "n/a"
    val state = copyMessage(
        when {
            !result.probeRan -> TeeCheckValueCopyKey.CHK_SKIPPED
            !result.measurementAvailable -> TeeCheckValueCopyKey.CHK_SC_MEASUREMENT_UNAVAILABLE
            !result.ratioEligible -> TeeCheckValueCopyKey.CHK_SC_RATIO_SKIPPED
            result.suspicious -> TeeCheckValueCopyKey.CHK_SC_POSITIVE
            else -> TeeCheckValueCopyKey.CHK_SC_NOT_POSITIVE
        },
    )
    val attemptedPairs = result.attemptedPairCount.takeIf { it > 0 } ?: result.sampleCount
    val successfulPairs = result.successfulPairCount.takeIf { it > 0 } ?: result.sampleCount
    val technicalTail = buildString {
        append("failedPairs=${result.failedPairCount}/$attemptedPairs")
        append(" • outlierFiltered=${result.filteredOutlierCount}/$successfulPairs")
        append(" • samples=${result.sampleCount}")
    }
    return joinCopy(
        timerSource,
        affinity,
        copyMessage(TeeCheckValueCopyKey.CHK_SC_ATTESTED, rawArg(avgAttested)),
        copyMessage(TeeCheckValueCopyKey.CHK_SC_NON_ATTESTED, rawArg(avgNonAttested)),
        copyMessage(TeeCheckValueCopyKey.CHK_SC_DIFF, rawArg(diff)),
        copyMessage(TeeCheckValueCopyKey.CHK_SC_RATIO, nested(ratioLabel)),
        copyMessage(TeeCheckValueCopyKey.CHK_SC_THRESHOLD, rawArg(thresholdRatio)),
        rawBody(technicalTail),
        result.ratioSkipReason?.takeIf { it.isNotBlank() }?.let { rawBody(it) },
        state,
        result.failureReason?.takeIf { it.isNotBlank() }?.let { rawBody("reason $it") },
    )
}

internal fun timingSideChannelSummaryCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.timingSideChannel
    timingSideChannelSkipSignature(result)?.let { return timingSideChannelSkipSummaryCopy(it) }
    val timerSource = timingSideChannelTimerSourceCopy(artifacts)
    val thresholdRatio = String.format(Locale.US, "%.1fx", TIMING_SIDE_CHANNEL_THRESHOLD_RATIO)
    if (!result.measurementAvailable) {
        val reason = result.failureReason?.let { rawBody(it) }
            ?: copyMessage(TeeCheckValueCopyKey.CHK_REASON_UNAVAILABLE)
        return copyMessage(
            TeeCheckValueCopyKey.CHK_SC_SUMMARY_UNAVAILABLE,
            nested(timerSource),
            nested(reason),
        )
    }
    if (!result.ratioEligible) {
        val reason = result.ratioSkipReason
            ?: "insufficientSamples=${result.sampleCount}/$MIN_RATIO_SAMPLE_COUNT"
        return copyMessage(
            TeeCheckValueCopyKey.CHK_SC_SUMMARY_SKIPPED,
            nested(timerSource),
            rawArg(reason),
        )
    }
    val ratio = timingSideChannelRatio(result.avgAttestedMillis, result.avgNonAttestedMillis)
    val direction = ratio?.let { value ->
        val ratioText = String.format(Locale.US, "%.2fx", value)
        if (value > TIMING_SIDE_CHANNEL_THRESHOLD_RATIO) {
            copyMessage(
                TeeCheckValueCopyKey.CHK_SC_RATIO_EXCEEDED,
                rawArg(ratioText),
                rawArg(thresholdRatio),
            )
        } else {
            copyMessage(
                TeeCheckValueCopyKey.CHK_SC_RATIO_WITHIN,
                rawArg(ratioText),
                rawArg(thresholdRatio),
            )
        }
    } ?: copyMessage(TeeCheckValueCopyKey.CHK_SC_RATIO_UNAVAILABLE)
    return copyMessage(
        TeeCheckValueCopyKey.CHK_SC_SUMMARY_SUPPLEMENTARY,
        nested(timerSource),
        nested(direction),
    )
}

internal fun keyboxValueCopy(artifacts: TeeScanArtifacts): TeeText = when {
    !artifacts.keyboxImport.executed -> copyMessage(TeeCheckValueCopyKey.CHK_SKIPPED)
    artifacts.keyboxImport.markerPreserved -> copyMessage(TeeCheckValueCopyKey.CHK_MARKER_PRESERVED)
    else -> copyMessage(TeeCheckValueCopyKey.CHK_MARKER_REPLACED)
}

internal fun importKeyNarrativeValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.importKeyRetainedAttestationNarrative
    val status = copyMessage(
        when {
            result.anomalyKind == ImportKeyRetainedAttestationAnomalyKind.IMPORT_UNSUPPORTED ->
                TeeValueCopyKey.VAL_UNAVAILABLE
            !result.executed -> TeeValueCopyKey.VAL_UNAVAILABLE
            result.retainedNarrativeDetected -> TeeCheckValueCopyKey.CHK_MATCHED
            result.importSupported && result.markerImportBaselineClean -> TeeCheckValueCopyKey.CHK_CLEAN
            else -> TeeValueCopyKey.VAL_UNAVAILABLE
        },
    )
    val detail = skipDetailCopy(
        artifacts,
        result.detail,
        TeeSkipDetailCopyKey.SKIP_IMPORT_KEY_NARRATIVE,
    )
    return if (artifacts.deepChecksSkipped || result.detail.isNotBlank()) joinCopy(status, detail) else status
}

internal fun oversizedChallengeValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.oversizedChallenge
    return when {
        !result.executed -> notRunCopy(probeError = null)
        result.acceptedOversizedChallenge ->
            copyMessage(TeeCheckValueCopyKey.CHK_OVERSIZED_ACCEPTED, rawArg(result.acceptedSizesLabel()))
        result.inconclusiveSizes.isNotEmpty() -> rawBody(result.detail)
        result.confirmedRejectedSizes.isNotEmpty() -> copyMessage(
            TeeCheckValueCopyKey.CHK_OVERSIZED_CONFIRMED_REJECTION,
            rawArg(result.confirmedRejectedSizes.joinToString()),
        )
        else -> copyMessage(TeeCheckValueCopyKey.CHK_OVERSIZED_NOT_VERIFIED)
    }
}

internal fun keystore2ValueCopy(artifacts: TeeScanArtifacts): TeeText = when {
    artifacts.keystore2Hook.javaHookDetected ->
        copyMessage(TeeValueCopyKey.VAL_KEYSTORE2_JAVA_REPLY)
    artifacts.keystore2Hook.nativeStyleResponse ->
        copyMessage(TeeValueCopyKey.VAL_KEYSTORE2_NATIVE_REPLY)
    !artifacts.keystore2Hook.available -> copyMessage(TeeValueCopyKey.VAL_UNAVAILABLE)
    else -> artifacts.keystore2Hook.errorCode?.let {
        copyMessage(TeeValueCopyKey.VAL_KEYSTORE2_ERROR_STATUS, rawArg(it.toString()))
    } ?: copyMessage(TeeValueCopyKey.VAL_KEYSTORE2_UNEXPECTED_REPLY)
}

internal fun checkValue(key: TeeCopyKey, vararg args: TeeTextArg = emptyArray()): TeeText =
    copyMessage(key, *args)

internal fun cryptoCheckName(key: TeeCryptoCheckCopyKey): TeeText = copyMessage(key)
