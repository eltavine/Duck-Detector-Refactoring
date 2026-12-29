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

import com.eltavine.duckdetector.features.tee.data.verification.keystore.GrantSelfDomainAnomalyKind
import com.eltavine.duckdetector.features.tee.data.verification.keystore.SyntheticGrantGetKeyEntryAccessVectorBlindnessAnomalyKind
import com.eltavine.duckdetector.features.tee.data.verification.keystore.SyntheticGrantGranteeBlindReadbackAnomalyKind
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCheckValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSkipDetailCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey

private fun grantStatusWithTail(statusKey: TeeCopyKey, tail: String): TeeText =
    joinWith(
        TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
        copyMessage(statusKey),
        rawBody(tail),
    )

private fun grantDetailCopy(
    artifacts: TeeScanArtifacts,
    detail: String,
    skipKey: TeeSkipDetailCopyKey,
): TeeText = if (artifacts.deepChecksSkipped) copyMessage(skipKey) else rawBody(detail)

private fun withGrantDetail(
    artifacts: TeeScanArtifacts,
    base: TeeText,
    detail: String,
    skipKey: TeeSkipDetailCopyKey,
): TeeText {
    if (!artifacts.deepChecksSkipped && detail.isBlank()) return base
    return joinCopy(base, grantDetailCopy(artifacts, detail, skipKey))
}

internal fun grantDomainFullChainSplitValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.grantDomainFullChainSplit
    fun withRawDetail(base: TeeText, detail: String): TeeText =
        withGrantDetail(artifacts, base, detail, TeeSkipDetailCopyKey.SKIP_GRANT_DOMAIN)
    return when {
        result.executed && result.splitDetected -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                append(" owner=${result.ownerChainLength}")
                append(" grantee=${result.granteeChainLength}")
                result.mismatchIndex?.let { append(" mismatchIndex=$it") }
                result.granteeUid?.let { append(" uid=$it") }
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_MATCHED, tail),
                result.detail,
            )
        }
        result.executed && result.available -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                append(" length=${result.ownerChainLength}")
                result.granteeUid?.let { append(" uid=$it") }
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_CLEAN, tail),
                result.detail,
            )
        }
        else -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                result.ownerChainLength.takeIf { it > 0 }?.let { append(" owner=$it") }
                result.granteeUid?.let { append(" uid=$it") }
            }
            withRawDetail(
                grantStatusWithTail(TeeValueCopyKey.VAL_UNAVAILABLE, tail),
                result.detail,
            )
        }
    }
}

internal fun syntheticGrantGranteeBlindReadbackValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.syntheticGrantGranteeBlindReadback
    fun withRawDetail(base: TeeText, detail: String): TeeText =
        withGrantDetail(artifacts, base, detail, TeeSkipDetailCopyKey.SKIP_SYNTHETIC_GRANT_GRANTEE)
    return when {
        result.anomalyKind ==
            SyntheticGrantGranteeBlindReadbackAnomalyKind.NON_GRANTEE_READBACK_ALLOWED -> {
            val tail = buildString {
                append("kind=NON_GRANTEE_READBACK_ALLOWED")
                result.granteeUid?.let { append(" uid=$it") }
                append(" ownerReplay=true")
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_MATCHED, tail),
                result.detail,
            )
        }
        result.executed && result.available &&
            result.anomalyKind == SyntheticGrantGranteeBlindReadbackAnomalyKind.NONE -> {
            val tail = buildString {
                append("kind=NONE")
                result.granteeUid?.let { append(" uid=$it") }
                append(" ownerReplay=KEY_NOT_FOUND")
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_CLEAN, tail),
                result.detail,
            )
        }
        result.anomalyKind ==
            SyntheticGrantGranteeBlindReadbackAnomalyKind.SKIPPED_AFTER_EXISTING_GRANT_DANGER ->
            joinCopy(
                copyMessage(TeeCheckValueCopyKey.CHK_SKIPPED),
                grantDetailCopy(artifacts, result.detail, TeeSkipDetailCopyKey.SKIP_SYNTHETIC_GRANT_GRANTEE),
            )
        else -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                result.ownerReplayErrorKind?.let { append(" ownerReplay=$it") }
            }
            withRawDetail(
                grantStatusWithTail(TeeValueCopyKey.VAL_UNAVAILABLE, tail),
                result.detail,
            )
        }
    }
}

internal fun syntheticGrantGetKeyEntryAccessVectorBlindnessValueCopy(
    artifacts: TeeScanArtifacts,
): TeeText {
    val result = artifacts.syntheticGrantGetKeyEntryAccessVectorBlindness
    fun withRawDetail(base: TeeText, detail: String): TeeText =
        withGrantDetail(artifacts, base, detail, TeeSkipDetailCopyKey.SKIP_SYNTHETIC_GRANT_ACCESS_VECTOR)
    return when {
        result.anomalyKind ==
            SyntheticGrantGetKeyEntryAccessVectorBlindnessAnomalyKind.GET_KEY_ENTRY_WITHOUT_GET_INFO_ALLOWED -> {
            val tail = buildString {
                append("kind=GET_KEY_ENTRY_WITHOUT_GET_INFO_ALLOWED")
                result.granteeUid?.let { append(" uid=$it") }
                result.accessVector?.let { append(" accessVector=$it") }
                append(" granteeRead=true")
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_MATCHED, tail),
                result.detail,
            )
        }
        result.executed && result.available &&
            result.anomalyKind == SyntheticGrantGetKeyEntryAccessVectorBlindnessAnomalyKind.NONE -> {
            val tail = buildString {
                append("kind=NONE")
                result.granteeUid?.let { append(" uid=$it") }
                result.accessVector?.let { append(" accessVector=$it") }
                append(" granteeRead=PERMISSION_DENIED")
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_CLEAN, tail),
                result.detail,
            )
        }
        result.anomalyKind ==
            SyntheticGrantGetKeyEntryAccessVectorBlindnessAnomalyKind.SKIPPED_AFTER_EXISTING_GRANT_DANGER ->
            joinCopy(
                copyMessage(TeeCheckValueCopyKey.CHK_SKIPPED),
                grantDetailCopy(artifacts, result.detail, TeeSkipDetailCopyKey.SKIP_SYNTHETIC_GRANT_ACCESS_VECTOR),
            )
        else -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                result.granteeReadErrorKind?.let { append(" granteeRead=$it") }
                result.accessVector?.let { append(" accessVector=$it") }
            }
            withRawDetail(
                grantStatusWithTail(TeeValueCopyKey.VAL_UNAVAILABLE, tail),
                result.detail,
            )
        }
    }
}

internal fun grantSelfDomainFullChainSplitValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.grantSelfDomainFullChainSplit
    fun withRawDetail(base: TeeText, detail: String): TeeText =
        withGrantDetail(artifacts, base, detail, TeeSkipDetailCopyKey.SKIP_GRANT_SELF)
    return when {
        result.anomalyKind == GrantSelfDomainAnomalyKind.SELF_GRANT_ATTESTATION_APP_KEY_NOT_FOUND -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                if (result.grantIdPresent) append(" grantId=true")
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_MATCHED, tail),
                result.detail,
            )
        }
        result.executed && result.splitDetected -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                append(" owner=${result.ownerChainLength}")
                append(" grant=${result.grantChainLength}")
                result.mismatchIndex?.let { append(" mismatchIndex=$it") }
                if (result.grantIdPresent) append(" grantId=true")
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_MATCHED, tail),
                result.detail,
            )
        }
        result.executed && result.available -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                append(" length=${result.ownerChainLength}")
                if (result.grantIdPresent) append(" grantId=true")
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_CLEAN, tail),
                result.detail,
            )
        }
        else -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                result.ownerChainLength.takeIf { it > 0 }?.let { append(" owner=$it") }
                if (result.grantIdPresent) append(" grantId=true")
            }
            withRawDetail(
                grantStatusWithTail(TeeValueCopyKey.VAL_UNAVAILABLE, tail),
                result.detail,
            )
        }
    }
}

private fun grantUpdateSubcomponentValueCopy(artifacts: TeeScanArtifacts): TeeText? {
    val crypto = artifacts.keyMintCapability.crypto
    if (!artifacts.keyMintCapability.executed || !crypto.grantUpdateSubcomponentExecuted) {
        return null
    }
    return if (crypto.grantUpdateSubcomponentOk) {
        copyMessage(TeeCheckValueCopyKey.CHK_GRANT_OK)
    } else {
        copyMessage(TeeCheckValueCopyKey.CHK_GRANT_FAILED, rawArg(crypto.grantUpdateSubcomponentDetail))
    }
}

internal fun updateSubcomponentValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val base = when {
        !artifacts.updateSubcomponent.executed ->
            notRunCopy(artifacts.updateSubcomponent.probeError)
        artifacts.updateSubcomponent.keyNotFoundStyleFailure ->
            copyMessage(TeeCheckValueCopyKey.CHK_KEY_NOT_FOUND_STYLE_FAILURE)
        artifacts.updateSubcomponent.updateSucceeded -> copyMessage(TeeCheckValueCopyKey.CHK_NO_ANOMALY)
        else -> copyMessage(TeeCheckValueCopyKey.CHK_UNEXPECTED_FAILURE)
    }
    val grant = grantUpdateSubcomponentValueCopy(artifacts) ?: return base
    return joinCopy(base, copyMessage(TeeCheckValueCopyKey.CHK_GRANT_PREFIX, nested(grant)))
}

internal fun updateSubcomponentFailureSummaryCopy(artifacts: TeeScanArtifacts): TeeText {
    val parts = buildList {
        if (artifacts.updateSubcomponent.keyNotFoundStyleFailure) {
            add(copyMessage(TeeCheckValueCopyKey.CHK_UPDATE_SETKEYENTRY_FAILED))
        }
        if (grantUpdateSubcomponentFailed(artifacts)) {
            add(copyMessage(TeeCheckValueCopyKey.CHK_UPDATE_GRANT_NO_ROUNDTRIP))
        }
    }
    val joined = parts.reduceOrNull { accumulator, next ->
        copyMessage(TeeCheckValueCopyKey.CHK_SEMICOLON_PAIR, nested(accumulator), nested(next))
    } ?: rawBody("")
    return copyMessage(TeeCheckValueCopyKey.CHK_PERIOD, nested(joined))
}

internal fun updateSubcomponentStaleResponsePersistenceValueCopy(
    artifacts: TeeScanArtifacts,
): TeeText {
    val result = artifacts.updateSubcomponentStaleResponsePersistence
    fun withRawDetail(base: TeeText, detail: String): TeeText =
        withGrantDetail(artifacts, base, detail, TeeSkipDetailCopyKey.SKIP_UPDATE_STALE)
    return when {
        result.staleNarrativeDetected -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                append(" retained=${result.retainedCertificateCount}")
                append(" prior=${result.priorChainLength}")
                append(" post=${result.postChainLength}")
                append(" leafMatchesMarker=${result.postLeafMatchesMarker}")
                result.retainedFingerprint?.let { append(" retainedSha=$it") }
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_MATCHED, tail),
                result.detail,
            )
        }
        result.executed && result.available -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                append(" prior=${result.priorChainLength}")
                append(" post=${result.postChainLength}")
                append(" leafMatchesMarker=${result.postLeafMatchesMarker}")
            }
            withRawDetail(
                grantStatusWithTail(TeeCheckValueCopyKey.CHK_CLEAN, tail),
                result.detail,
            )
        }
        else -> {
            val tail = buildString {
                append("kind=${result.anomalyKind.name}")
                result.priorChainLength.takeIf { it > 0 }?.let { append(" prior=$it") }
                result.postChainLength.takeIf { it > 0 }?.let { append(" post=$it") }
                append(" supportGate=${result.supportGateClean}")
                append(" updateSucceeded=${result.updateSucceeded}")
            }
            withRawDetail(
                grantStatusWithTail(TeeValueCopyKey.VAL_UNAVAILABLE, tail),
                result.detail,
            )
        }
    }
}
