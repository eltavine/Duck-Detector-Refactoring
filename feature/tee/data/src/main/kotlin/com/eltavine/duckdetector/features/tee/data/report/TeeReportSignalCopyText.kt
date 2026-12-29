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

import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSignalCopy
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey

internal fun signalCopy(labelKey: TeeRowCopyKey, value: TeeText): TeeSignalCopy =
    TeeSignalCopy(label = rowMessage(labelKey), value = value)

internal fun indicatorValueCopy(
    policyHardIndicators: List<com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem>,
    policySoftIndicators: List<com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem>,
    supplementaryIndicators: List<com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem>,
): TeeText = joinCopy(
    copyMessage(TeeValueCopyKey.VAL_SIGNAL_POLICY_HARD, countArg(policyHardIndicators.size)),
    copyMessage(TeeValueCopyKey.VAL_SIGNAL_POLICY_REVIEW, countArg(policySoftIndicators.size)),
    copyMessage(TeeValueCopyKey.VAL_SIGNAL_LOCAL, countArg(supplementaryIndicators.size)),
)

internal fun modeSignalCopy(artifacts: TeeScanArtifacts): TeeText? = when (generateModeAnomalyState(artifacts)) {
    GenerateModeAnomalyState.MATCHED -> copyMessage(TeeValueCopyKey.VAL_SIGNAL_MODE_MATCHED)
    GenerateModeAnomalyState.REVIEW -> copyMessage(TeeValueCopyKey.VAL_SIGNAL_MODE_REVIEW)
    GenerateModeAnomalyState.CLEAN, GenerateModeAnomalyState.UNAVAILABLE -> null
}

internal fun generateModeAnomalyCopy(artifacts: TeeScanArtifacts): TeeText = when (generateModeAnomalyState(artifacts)) {
    GenerateModeAnomalyState.MATCHED -> copyMessage(TeeValueCopyKey.VAL_GENERATE_MODE_FINGERPRINT)
    GenerateModeAnomalyState.REVIEW -> copyMessage(TeeValueCopyKey.VAL_GENERATE_MODE_REVIEW_BODY)
    GenerateModeAnomalyState.CLEAN -> copyMessage(TeeValueCopyKey.VAL_GENERATE_MODE_CLEAN_BODY)
    GenerateModeAnomalyState.UNAVAILABLE -> copyMessage(TeeValueCopyKey.VAL_GENERATE_MODE_UNAVAILABLE_BODY)
}

internal fun crlSignalCopy(artifacts: TeeScanArtifacts): TeeText = copyMessage(
    when {
        hasHardRevocation(artifacts) -> TeeValueCopyKey.VAL_SIGNAL_CRL_REVOKED
        hasLocalMassAbuseRevocation(artifacts) -> TeeValueCopyKey.VAL_SIGNAL_CRL_MASS_ABUSE
        artifacts.crl.networkState.mode == com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode.ACTIVE ->
            TeeValueCopyKey.VAL_SIGNAL_CRL_ONLINE
        artifacts.crl.networkState.mode == com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode.CONSENT_REQUIRED ->
            TeeValueCopyKey.VAL_SIGNAL_CRL_BUILT_IN
        artifacts.crl.networkState.mode == com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode.SKIPPED ->
            TeeValueCopyKey.VAL_SIGNAL_CRL_BUILT_IN
        artifacts.crl.networkState.mode == com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode.ERROR &&
            artifacts.crl.networkState.usedCache -> TeeValueCopyKey.VAL_SIGNAL_CRL_BUILT_IN
        artifacts.crl.networkState.mode == com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode.ERROR ->
            TeeValueCopyKey.VAL_SIGNAL_CRL_ERROR
        else -> TeeValueCopyKey.VAL_SIGNAL_CRL_OFFLINE
    },
)

internal fun bootSignalCopy(artifacts: TeeScanArtifacts): TeeText {
    val root = artifacts.snapshot.rootOfTrust
    return copyMessage(
        when {
            artifacts.bootConsistency.hasHardAnomaly -> TeeValueCopyKey.VAL_SIGNAL_BOOT_MISMATCH
            artifacts.isolatedVbmeta.state == IsolatedVbmetaState.MISMATCH ->
                TeeValueCopyKey.VAL_SIGNAL_BOOT_PROCESS_MISMATCH
            root == null -> TeeValueCopyKey.VAL_SIGNAL_BOOT_UNAVAILABLE
            !artifacts.bootConsistency.runtimePropsAvailable -> TeeValueCopyKey.VAL_SIGNAL_BOOT_UNAVAILABLE
            artifacts.bootConsistency.runtimeComparisonPerformed -> TeeValueCopyKey.VAL_SIGNAL_BOOT_MATCHED
            else -> TeeValueCopyKey.VAL_SIGNAL_BOOT_STATE_ONLY
        },
    )
}

internal fun keystore2SignalCopy(artifacts: TeeScanArtifacts): TeeText {
    val hook = artifacts.keystore2Hook
    return when {
        hook.javaHookDetected -> copyMessage(TeeValueCopyKey.VAL_KEYSTORE2_JAVA_REPLY)
        hook.nativeStyleResponse -> copyMessage(TeeValueCopyKey.VAL_KEYSTORE2_NATIVE_REPLY)
        !hook.available -> copyMessage(TeeValueCopyKey.VAL_UNAVAILABLE)
        hook.errorCode != null -> copyMessage(
            TeeValueCopyKey.VAL_KEYSTORE2_ERROR_STATUS,
            rawArg(hook.errorCode.toString()),
        )
        else -> copyMessage(TeeValueCopyKey.VAL_KEYSTORE2_UNEXPECTED_REPLY)
    }
}

internal fun nativeSignalCopy(artifacts: TeeScanArtifacts): TeeText = nativeSignalValueCopy(artifacts)
