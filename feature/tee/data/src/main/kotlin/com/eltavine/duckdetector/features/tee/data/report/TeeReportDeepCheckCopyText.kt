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

import com.eltavine.duckdetector.features.tee.data.verification.keystore.GcmAadOrder
import com.eltavine.duckdetector.features.tee.data.verification.keystore.OperationErrorPathResult
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCheckValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSkipDetailCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText

internal fun keyMetadataSemanticsValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.keyMetadataSemantics
    return copyMessage(
        when {
            !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
            result.usesKeyIdDomain && result.aliasCleared -> TeeCheckValueCopyKey.CHK_KEY_ID_NORMALIZED
            else -> TeeCheckValueCopyKey.CHK_DESCRIPTOR_MISMATCH
        },
    )
}

internal fun keyMetadataShapeValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.keyMetadataShape
    return copyMessage(
        when {
            !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
            result.modificationTimeValid && result.hasOriginTag ->
                TeeCheckValueCopyKey.CHK_SYSTEM_FIELDS_PRESENT
            else -> TeeCheckValueCopyKey.CHK_SYSTEM_FIELDS_MISSING
        },
    )
}

internal fun operationErrorPathStatusCopy(result: OperationErrorPathResult): TeeText = copyMessage(
    when {
        !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
        result.oversizedUpdateRejected == false ->
            TeeCheckValueCopyKey.CHK_OVERSIZED_UPDATE_ACCEPTED
        result.abortInvalidatedHandle == false ->
            TeeCheckValueCopyKey.CHK_UPDATE_SUCCEEDED_AFTER_ABORT
        result.gcmAadOrder == GcmAadOrder.LATE_AAD_ACCEPTED ->
            TeeCheckValueCopyKey.CHK_AAD_AFTER_DATA
        result.gcmAadOrder == GcmAadOrder.ABORT_ACCEPTED_AFTER_INVALID_TAG ->
            TeeCheckValueCopyKey.CHK_ABORT_AFTER_INVALID_TAG
        result.subChecksIncomplete -> TeeCheckValueCopyKey.CHK_PARTIALLY_EVALUATED
        result.updateAadRejected == false -> TeeCheckValueCopyKey.CHK_SIGNING_ACCEPTED_AAD
        result.fallbackCompatParamsUsed -> TeeCheckValueCopyKey.CHK_COMPATIBILITY_PARAMETERS_USED
        else -> TeeCheckValueCopyKey.CHK_OPERATION_ERRORS_MATCHED
    },
)

internal fun operationErrorPathValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.operationErrorPath
    if (!result.executed && result.probeError != null) return notRunCopy(result.probeError)
    val status = operationErrorPathStatusCopy(result)
    val detail = skipDetailCopy(
        artifacts,
        result.detail,
        TeeSkipDetailCopyKey.SKIP_OPERATION_ERROR_PATH,
    )
    return if (artifacts.deepChecksSkipped || result.detail.isNotBlank()) joinCopy(status, detail) else status
}

internal fun pruningValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.pruning
    if (result.operationsCreated == 0) {
        val detailArg = if (artifacts.deepChecksSkipped) {
            nested(copyMessage(TeeSkipDetailCopyKey.SKIP_PRUNING))
        } else {
            rawArg(result.detail)
        }
        return copyMessage(TeeCheckValueCopyKey.CHK_PRUNING_UNAVAILABLE, detailArg)
    }
    val tail = if (result.suspicious) {
        copyMessage(TeeCheckValueCopyKey.CHK_PRUNING_NO_INVALIDATION, rawArg(result.detail))
    } else {
        rawBody(result.detail)
    }
    return copyMessage(
        TeeCheckValueCopyKey.CHK_PRUNING_RESULT,
        rawArg(result.invalidatedOperations.toString()),
        rawArg(result.operationsCreated.toString()),
        nested(tail),
    )
}

internal fun dualAlgorithmValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.dualAlgorithm
    return when {
        !result.executed -> notRunCopy(result.probeError)
        result.mismatchDetected -> copyMessage(TeeCheckValueCopyKey.CHK_RSA_EC_DIFFERENCE)
        else -> copyMessage(TeeCheckValueCopyKey.CHK_RSA_EC_ALIGNED)
    }
}

internal fun idAttestationValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.idAttestation
    return when {
        !result.probeRan -> copyMessage(TeeCheckValueCopyKey.CHK_SKIPPED)
        result.mismatches.isNotEmpty() ->
            copyMessage(TeeCheckValueCopyKey.CHK_ID_MISMATCH_COUNT, rawArg(result.mismatches.size.toString()))
        result.unavailableFields.size >= 5 -> copyMessage(TeeCheckValueCopyKey.CHK_NO_COMPARABLE_IDS)
        result.unavailableFields.isNotEmpty() -> copyMessage(
            TeeCheckValueCopyKey.CHK_COMPARABLE_FIELDS_NOT_EXPOSED,
            rawArg(result.unavailableFields.size.toString()),
        )
        else -> copyMessage(TeeCheckValueCopyKey.CHK_AVAILABLE_FIELDS_ALIGNED)
    }
}

internal fun biometricIntegrationValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.biometricIntegration
    return copyMessage(
        when {
            !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
            !result.strongBiometricAvailable ->
                TeeCheckValueCopyKey.CHK_STRONG_BIOMETRIC_UNAVAILABLE
            result.keyCreated && result.keyRetrieved ->
                TeeCheckValueCopyKey.CHK_USER_AUTH_KEY_AVAILABLE
            result.keyCreated -> TeeCheckValueCopyKey.CHK_CREATED_GETKEY_NULL
            else -> TeeCheckValueCopyKey.CHK_USER_AUTH_KEY_FAILED
        },
    )
}

internal fun strongBoxValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val strongBox = artifacts.strongBox
    val binder = strongBox.binderObservation
    val binderFailure = binder?.takeIf { it.failed }?.summary
    strongBox.hardFailures.firstOrNull()?.let { failure ->
        return joinCopy(rawBody(failure), binderFailure?.let { rawBody(it) })
    }
    val state: TeeText = when {
        binderFailure != null -> rawBody(binderFailure)
        strongBox.available -> joinCopy(
            copyMessage(TeeCheckValueCopyKey.CHK_STRONGBOX_AVAILABLE),
            strongBox.keyInfoLevel?.let { rawBody(it) },
        )
        strongBox.requested -> joinCopy(
            copyMessage(TeeCheckValueCopyKey.CHK_STRONGBOX_NOT_CONFIRMED),
            strongBox.keyInfoUnavailableDetail.takeIf(String::isNotBlank)?.let { rawBody(it) },
        )
        binder != null -> rawBody(binder.summary)
        !strongBox.advertised -> copyMessage(TeeCheckValueCopyKey.CHK_STRONGBOX_NOT_ADVERTISED)
        else -> copyMessage(TeeCheckValueCopyKey.CHK_SKIPPED)
    }
    return joinCopy(listOf(state) + strongBox.warnings.map { rawBody(it) })
}

internal fun listEntriesConsistencyValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.listEntriesConsistency
    return copyMessage(
        when {
            !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
            result.badParcelableLikeCrash -> TeeCheckValueCopyKey.CHK_BAD_PARCELABLE_CRASH
            result.inconsistent -> TeeCheckValueCopyKey.CHK_CONTAINS_ALIAS_MISMATCH
            else -> TeeCheckValueCopyKey.CHK_ALIAS_ALIGNED
        },
    )
}

internal fun listEntriesBatchedValueCopy(artifacts: TeeScanArtifacts): TeeText {
    val result = artifacts.listEntriesBatched
    return copyMessage(
        when {
            !result.executed -> TeeCheckValueCopyKey.CHK_SKIPPED
            result.cursorEchoed -> TeeCheckValueCopyKey.CHK_CURSOR_ECHOED
            result.expectedNextMissing -> TeeCheckValueCopyKey.CHK_EXPECTED_NEXT_MISSING
            else -> TeeCheckValueCopyKey.CHK_CURSOR_SEMANTICS_ALIGNED
        },
    )
}
