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

import com.eltavine.duckdetector.capability.attestation.data.AttestationSnapshot
import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.features.tee.domain.TeeNetworkMode
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValuePluralCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg

/** Typed counterparts of the trust-path and revocation value producers. */
internal fun certificatePathCopy(artifacts: TeeScanArtifacts): TeeText = copyMessage(
    when {
        certificatePathsVerified(artifacts) -> TeeValueCopyKey.VAL_VERIFIED
        certificatePathsObservationOnly(artifacts) -> TeeValueCopyKey.VAL_OBSERVED_ISSUER
        certificatePathsHaveUnverifiedIssuer(artifacts) -> TeeValueCopyKey.VAL_UNVERIFIED_ISSUER
        certificatePathsIncomplete(artifacts) -> TeeValueCopyKey.VAL_STRONGBOX_CHAIN_UNAVAILABLE
        else -> TeeValueCopyKey.VAL_INVALID
    },
)

internal fun rkpValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val rkp = artifacts.rkp
    return when {
        rkp.provisioned && !artifacts.trust.chainSignatureValid ->
            copyMessage(TeeValueCopyKey.VAL_RKP_OBSERVED_LOCAL_CHAIN_FAILED)

        rkp.provisioned && hasLocalTrustReviewSignals(artifacts.trust) ->
            copyMessage(TeeValueCopyKey.VAL_RKP_OBSERVED_LOCAL_TRUST_REVIEW)

        rkp.provisioned && rkp.validityDays != null ->
            rkp.validityDays?.let { copyMessage(TeeValueCopyKey.VAL_RKP_PROVISIONED_LEAF, countArg(it)) }!!

        rkp.provisioned -> copyMessage(TeeValueCopyKey.VAL_RKP_PROVISIONED)
        rkp.consistencyIssue != null -> copyMessage(TeeValueCopyKey.VAL_RKP_REVIEW_PROVISIONING)
        else -> copyMessage(TeeValueCopyKey.VAL_RKP_NOT_OBSERVED)
    }
}

internal fun crlValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val network = artifacts.crl.networkState
    val source = copyMessage(
        when (network.mode) {
            TeeNetworkMode.ACTIVE -> TeeValueCopyKey.VAL_CRL_SOURCE_ONLINE
            TeeNetworkMode.ERROR -> if (network.usedCache) {
                TeeValueCopyKey.VAL_CRL_SOURCE_BUILT_IN
            } else {
                TeeValueCopyKey.VAL_CRL_SOURCE_UNAVAILABLE
            }

            else -> TeeValueCopyKey.VAL_CRL_SOURCE_BUILT_IN
        },
    )
    val status = if (network.mode == TeeNetworkMode.ACTIVE || network.usedCache) {
        when {
            artifacts.crl.revokedCertificates.isEmpty() ->
                copyMessage(TeeValueCopyKey.VAL_CRL_STATUS_CLEAN)
            hasLocalMassAbuseRevocation(artifacts) && !hasHardRevocation(artifacts) ->
                copyMessage(TeeValueCopyKey.VAL_CRL_STATUS_MASS_ABUSE)
            else -> countedPlural(
                TeeValuePluralCopyKey.VAL_CRL_REVOKED_COUNT,
                artifacts.crl.revokedCertificates.size,
            )
        }
    } else {
        null
    }
    val detail = network.detail?.takeIf { it.isNotBlank() }?.let(::rawBody)
    return joinCopy(source, status, detail)
}

internal fun bootConsistencyCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.bootConsistency
    val root = artifacts.snapshot.rootOfTrust
    val main = copyMessage(
        when {
            result.hasHardAnomaly -> TeeValueCopyKey.VAL_BOOT_MISMATCH_DETAIL
            root == null -> TeeValueCopyKey.VAL_BOOT_UNAVAILABLE_DETAIL
            !result.runtimePropsAvailable -> TeeValueCopyKey.VAL_BOOT_UNAVAILABLE_DETAIL
            result.runtimeComparisonPerformed -> TeeValueCopyKey.VAL_BOOT_MATCHED_DETAIL
            else -> TeeValueCopyKey.VAL_BOOT_STATE_ONLY_DETAIL
        },
        nested(bootConsistencyDetailCopy(artifacts)),
    )
    return if (artifacts.isolatedVbmeta.state == IsolatedVbmetaState.NOT_RUN) {
        main
    } else {
        copyMessage(
            TeeValueCopyKey.VAL_BOOT_WITH_ISOLATED,
            nested(main),
            nested(artifacts.isolatedVbmeta.detailCopy ?: rawBody(artifacts.isolatedVbmeta.detail)),
        )
    }
}

/**
 * Typed counterpart of the boot consistency detail sentence. The shared capability result only
 * carries aggregate flags, so the sentence is derived from the same public flags and snapshot
 * fields that the capability probe used. Raw evidence (digest values, property names) stays out
 * of the translated text.
 */
internal fun bootConsistencyDetailCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.bootConsistency
    val root = artifacts.snapshot.rootOfTrust ?: return when (result.detail) {
        DEFAULT_UNAVAILABLE_DETAIL -> copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_UNAVAILABLE)
        else -> copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_ROOT_MISSING)
    }
    val issues = buildList {
        if (result.vbmetaDigestMismatch) add(copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_DIGEST_MISMATCH))
        if (result.vbmetaDigestMissingWhileAttestedHashPresent) {
            add(copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_DIGEST_MISSING))
        }
        if (result.verifiedBootHashAllZeros) add(copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_HASH_ZEROS))
        if (result.verifiedBootKeyAllZeros) add(copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_KEY_ZEROS))
    }
    if (issues.isNotEmpty()) return joinWith(TeeValueCopyKey.VAL_LIST_SPACE_PAIR, issues)
    val state = root.verifiedBootState?.trim()?.lowercase()
    val comparesRuntimeDigest = state == "verified" || state == "self-signed"
    return when {
        state == "failed" -> copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_FAILED)
        state == "unverified" -> copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_UNVERIFIED)
        state == "verified" && root.deviceLocked == false ->
            copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_VERIFIED_UNLOCKED)
        !result.runtimePropsAvailable -> copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_PROPS_UNAVAILABLE)
        !comparesRuntimeDigest -> copyMessage(
            TeeValueCopyKey.VAL_BOOT_REASON_STATE_ONLY,
            nested(bootStateCopy(root.verifiedBootState)),
        )
        normalizedHexOrNull(root.verifiedBootHashHex) == null ->
            copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_NO_ATTESTED_HASH)
        result.runtimeVbmetaDigest == null ->
            copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_RUNTIME_UNAVAILABLE)
        else -> copyMessage(TeeValueCopyKey.VAL_BOOT_REASON_MATCHED)
    }
}

private const val DEFAULT_UNAVAILABLE_DETAIL = "Boot consistency check unavailable."

private fun normalizedHexOrNull(raw: String?): String? {
    val cleaned = raw
        ?.filterNot { it.isWhitespace() || it == ':' }
        ?.lowercase()
        ?.takeIf { it.isNotBlank() }
        ?: return null
    return cleaned.takeIf { value -> value.all { it in '0'..'9' || it in 'a'..'f' } }
}

/** Typed counterparts of the attestation value producers. */
internal fun tierValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val effective = effectiveTier(artifacts)
    val snapshot = artifacts.snapshot
    val parts = mutableListOf<TeeText>(tierText(effective))
    snapshot.attestationTier?.let { parts += copyMessage(TeeValueCopyKey.VAL_TIER_ATTEST, nested(tierText(it))) }
    snapshot.keymasterTier?.let { parts += copyMessage(TeeValueCopyKey.VAL_TIER_KEYMASTER, nested(tierText(it))) }
    val strongBoxAttestation = artifacts.strongBox.attestationTier
        .takeIf { artifacts.strongBox.available || it == TeeTier.STRONGBOX }
    if (strongBoxAttestation != null && strongBoxAttestation != effective) {
        parts += copyMessage(
            TeeValueCopyKey.VAL_TIER_STRONGBOX_ATTEST,
            nested(tierText(strongBoxAttestation)),
        )
    }
    return joinCopy(parts)
}

internal fun versionsCopy(snapshot: AttestationSnapshot): TeeText = copyMessage(
    TeeValueCopyKey.VAL_VERSIONS,
    versionValueCopy(snapshot.attestationVersion?.toString()),
    versionValueCopy(snapshot.keymasterVersion?.toString()),
    versionValueCopy(snapshot.osVersion),
)

private fun versionValueCopy(value: String?): TeeTextArg =
    value?.let(::rawArg) ?: nested(copyMessage(TeeValueCopyKey.VAL_NOT_APPLICABLE))

internal fun challengeCopy(snapshot: AttestationSnapshot): TeeText = when {
    snapshot.trustedAttestationIndex == null || snapshot.errorMessage != null ->
        copyMessage(TeeValueCopyKey.VAL_UNAVAILABLE)
    snapshot.challengeVerified -> snapshot.challengeSummary?.let {
        copyMessage(TeeValueCopyKey.VAL_CHALLENGE_MATCHED_DETAIL, rawArg(it))
    } ?: copyMessage(TeeValueCopyKey.VAL_CHALLENGE_MATCHED)
    else -> snapshot.challengeSummary?.let {
        copyMessage(TeeValueCopyKey.VAL_CHALLENGE_MISMATCH_DETAIL, rawArg(it))
    } ?: copyMessage(TeeValueCopyKey.VAL_CHALLENGE_MISMATCH)
}

internal fun verifiedBootCopy(snapshot: AttestationSnapshot): TeeText {
    val root = snapshot.rootOfTrust ?: return copyMessage(TeeValueCopyKey.VAL_UNAVAILABLE)
    val state = bootStateCopy(root.verifiedBootState)
    val lock = copyMessage(
        when (root.deviceLocked) {
            true -> TeeValueCopyKey.VAL_LOCK_LOCKED
            false -> TeeValueCopyKey.VAL_LOCK_UNLOCKED
            null -> TeeValueCopyKey.VAL_LOCK_UNKNOWN
        },
    )
    val hash = root.verifiedBootHashHex?.take(12)?.let(::rawBody)
    return joinCopy(state, lock, hash)
}

private fun bootStateCopy(rawState: String?): TeeText {
    return when (rawState) {
        "Verified" -> copyMessage(TeeValueCopyKey.VAL_BOOT_STATE_VERIFIED)
        "Unverified" -> copyMessage(TeeValueCopyKey.VAL_BOOT_STATE_UNVERIFIED)
        "SelfSigned" -> copyMessage(TeeValueCopyKey.VAL_BOOT_STATE_SELF_SIGNED)
        "Failed" -> copyMessage(TeeValueCopyKey.VAL_BOOT_STATE_FAILED)
        "Unknown", null -> copyMessage(TeeValueCopyKey.VAL_BOOT_STATE_UNKNOWN)
        else -> rawBody(rawState)
    }
}

internal fun deviceInfoCopy(snapshot: AttestationSnapshot): TeeText {
    val labels = deviceInfoLabelCopies(snapshot)
    return if (labels.isEmpty()) {
        copyMessage(
            if (snapshot.deviceUniqueAttestation) {
                TeeValueCopyKey.VAL_DEVICE_NO_COMPARABLE_IDS
            } else {
                TeeValueCopyKey.VAL_DEVICE_NOT_INCLUDED
            },
        )
    } else {
        val joined = joinWith(TeeValueCopyKey.VAL_LIST_COMMA_SPACE_PAIR, labels)
        if (snapshot.deviceUniqueAttestation) {
            copyMessage(TeeValueCopyKey.VAL_DEVICE_UNIQUE_SUFFIX, nested(joined))
        } else {
            joined
        }
    }
}

/** Mirrors `AttestedDeviceInfo.asDisplayMap()` key order without exposing the English map keys. */
private fun deviceInfoLabelCopies(snapshot: AttestationSnapshot): List<TeeText> {
    val info = snapshot.deviceInfo
    return buildList {
        info.brand?.let { add(copyMessage(TeeValueCopyKey.VAL_DEVICE_LABEL_BRAND)) }
        info.device?.let { add(copyMessage(TeeValueCopyKey.VAL_DEVICE_LABEL_DEVICE)) }
        info.product?.let { add(copyMessage(TeeValueCopyKey.VAL_DEVICE_LABEL_PRODUCT)) }
        info.manufacturer?.let { add(copyMessage(TeeValueCopyKey.VAL_DEVICE_LABEL_MANUFACTURER)) }
        info.model?.let { add(copyMessage(TeeValueCopyKey.VAL_DEVICE_LABEL_MODEL)) }
        info.serial?.let { add(copyMessage(TeeValueCopyKey.VAL_DEVICE_LABEL_SERIAL)) }
        info.imei?.let { add(copyMessage(TeeValueCopyKey.VAL_DEVICE_LABEL_IMEI)) }
        info.secondImei?.let { add(copyMessage(TeeValueCopyKey.VAL_DEVICE_LABEL_SECOND_IMEI)) }
        info.meid?.let { add(copyMessage(TeeValueCopyKey.VAL_DEVICE_LABEL_MEID)) }
    }
}

internal fun keyPropertiesCopy(snapshot: AttestationSnapshot): TeeText {
    val props = snapshot.keyProperties
    val algorithm = props.algorithm?.let { algorithm ->
        props.keySize?.let { rawBody("$algorithm $it") } ?: rawBody(algorithm)
    }
    val parts = listOfNotNull(
        algorithm,
        props.ecCurve?.let(::rawBody),
        props.origin?.let(::rawBody),
        props.rollbackResistant.takeIf { it }?.let {
            copyMessage(TeeValueCopyKey.VAL_PROP_ROLLBACK_RESISTANT)
        },
    )
    return if (parts.isEmpty()) copyMessage(TeeValueCopyKey.VAL_UNAVAILABLE) else joinCopy(parts)
}

internal fun authStateCopy(snapshot: AttestationSnapshot): TeeText {
    val auth = snapshot.authState
    return when {
        auth.noAuthRequired == true -> copyMessage(TeeValueCopyKey.VAL_AUTH_NONE_REQUIRED)
        auth.userAuthTypes.isNotEmpty() -> auth.authTimeoutSeconds?.let { timeout ->
            copyMessage(
                TeeValueCopyKey.VAL_AUTH_WITH_TIMEOUT,
                rawArg(auth.userAuthTypes.joinToString(separator = "/")),
                countArg(timeout),
            )
        } ?: rawBody(auth.userAuthTypes.joinToString(separator = "/"))
        auth.trustedConfirmationRequired || auth.trustedPresenceRequired ||
            auth.unlockedDeviceRequired -> joinCopy(
            auth.trustedConfirmationRequired.takeIf { it }?.let {
                copyMessage(TeeValueCopyKey.VAL_AUTH_CONFIRMATION)
            },
            auth.trustedPresenceRequired.takeIf { it }?.let {
                copyMessage(TeeValueCopyKey.VAL_AUTH_PRESENCE)
            },
            auth.unlockedDeviceRequired.takeIf { it }?.let {
                copyMessage(TeeValueCopyKey.VAL_AUTH_UNLOCKED)
            },
        )
        else -> copyMessage(TeeValueCopyKey.VAL_UNAVAILABLE)
    }
}

internal fun applicationInfoCopy(snapshot: AttestationSnapshot): TeeText {
    val packages = snapshot.applicationInfo.packageNames
    val digests = snapshot.applicationInfo.signatureDigestsSha256.size
    return when {
        packages.isNotEmpty() -> joinCopy(
            countedPlural(TeeValuePluralCopyKey.VAL_PACKAGE_COUNT, packages.size),
            countedPlural(TeeValuePluralCopyKey.VAL_SIGNER_DIGEST_COUNT, digests),
        )
        snapshot.applicationInfo.rawBytesHex != null ->
            copyMessage(TeeValueCopyKey.VAL_APPLICATION_RAW_ATTESTATION)
        else -> copyMessage(TeeValueCopyKey.VAL_UNAVAILABLE)
    }
}

internal fun chainLayoutCopy(artifacts: TeeScanArtifacts): TeeText {
    val trusted = artifacts.chainStructure.trustedAttestationIndex?.let {
        rawBody("#${it + 1}")
    } ?: copyMessage(TeeValueCopyKey.VAL_NOT_APPLICABLE)
    return copyMessage(
        TeeValueCopyKey.VAL_CHAIN_LAYOUT,
        countArg(artifacts.chainStructure.chainLength),
        countArg(artifacts.chainStructure.attestationExtensionCount),
        nested(trusted),
    )
}
