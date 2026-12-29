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

package com.eltavine.duckdetector.features.tee.data.soter

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.features.tee.domain.TeeSoterAnomaly
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey

private enum class SoterOutcomeKind {
    PREPARATION_FAILED,
    CLEANUP_UNAVAILABLE,
    SUCCEEDED,
    ABNORMAL_ENVIRONMENT,
    SERVICE_UNREACHABLE,
    ERROR_MESSAGE,
    KEY_PREPARATION_FAILED,
    SIGN_FAILED,
}

/**
 * Builds the typed counterpart of the Soter summary. Anomaly replies and probe errors stay raw;
 * generated framing and outcome sentences select keys from structured flags, never from text.
 */
internal fun soterSummaryCopy(
    serviceReachable: Boolean,
    keyPrepared: Boolean,
    signSessionAvailable: Boolean,
    errorMessage: String?,
    abnormalEnvironment: Boolean,
    anomalies: List<TeeSoterAnomaly>,
    preparationUnavailable: Boolean,
    cleanupUnavailable: Boolean,
    available: Boolean,
): TeeText {
    val kind = when {
        preparationUnavailable -> SoterOutcomeKind.PREPARATION_FAILED
        available && cleanupUnavailable -> SoterOutcomeKind.CLEANUP_UNAVAILABLE
        available -> SoterOutcomeKind.SUCCEEDED
        abnormalEnvironment -> SoterOutcomeKind.ABNORMAL_ENVIRONMENT
        !serviceReachable -> SoterOutcomeKind.SERVICE_UNREACHABLE
        errorMessage != null -> SoterOutcomeKind.ERROR_MESSAGE
        !keyPrepared -> SoterOutcomeKind.KEY_PREPARATION_FAILED
        else -> SoterOutcomeKind.SIGN_FAILED
    }
    val errorContainsSoter = errorMessage?.contains("soter", ignoreCase = true) == true
    val outcomeCopy = when (kind) {
        SoterOutcomeKind.PREPARATION_FAILED, SoterOutcomeKind.KEY_PREPARATION_FAILED ->
            soterMessage(TeeIndicatorCopyKey.IND_SOTER_PREP_FAILED_BODY)
        SoterOutcomeKind.CLEANUP_UNAVAILABLE ->
            soterMessage(TeeIndicatorCopyKey.IND_SOTER_CLEANUP_UNAVAILABLE_BODY)
        SoterOutcomeKind.SUCCEEDED -> soterMessage(TeeIndicatorCopyKey.IND_SOTER_SUCCESS_BODY)
        SoterOutcomeKind.ABNORMAL_ENVIRONMENT ->
            soterMessage(TeeIndicatorCopyKey.IND_SOTER_ABNORMAL_ENV_BODY)
        SoterOutcomeKind.SERVICE_UNREACHABLE ->
            soterMessage(TeeIndicatorCopyKey.IND_SOTER_SERVICE_UNREACHABLE_BODY)
        SoterOutcomeKind.ERROR_MESSAGE -> when {
            errorMessage == null -> soterMessage(TeeIndicatorCopyKey.IND_SOTER_SIGN_FAILED_BODY)
            errorContainsSoter -> DomainCopyText.Literal(errorMessage)
            else -> soterMessage(TeeIndicatorCopyKey.IND_SOTER_HINT_PREFIX, raw(errorMessage))
        }
        SoterOutcomeKind.SIGN_FAILED -> soterMessage(TeeIndicatorCopyKey.IND_SOTER_SIGN_FAILED_BODY)
    }
    val replyReview = anomalies.joinToString(separator = "; ") { it.detail }
    val base = when {
        anomalies.isEmpty() -> outcomeCopy
        available -> soterMessage(
            TeeIndicatorCopyKey.IND_SOTER_REVIEW_AVAILABLE_BODY,
            raw(replyReview),
        )
        kind == SoterOutcomeKind.ERROR_MESSAGE -> {
            val error = errorMessage.orEmpty().trimEnd('.')
            soterMessage(
                if (errorContainsSoter) {
                    TeeIndicatorCopyKey.IND_SOTER_ERROR_REVIEW_SUFFIX
                } else {
                    TeeIndicatorCopyKey.IND_SOTER_HINT_REVIEW_SUFFIX
                },
                raw(error),
                raw(replyReview),
            )
        }
        else -> soterSpace(
            outcomeCopy,
            soterMessage(TeeIndicatorCopyKey.IND_SOTER_REVIEW_SUFFIX, raw(replyReview)),
        )
    }
    val trailingError = errorMessage?.takeIf {
        it.isNotBlank() && kind != SoterOutcomeKind.ERROR_MESSAGE
    }
    return if (trailingError == null) {
        base
    } else {
        soterMessage(TeeIndicatorCopyKey.IND_SOTER_WITH_ERROR_SUFFIX, nested(base), raw(trailingError))
    }
}

private fun soterMessage(key: TeeCopyKey, vararg args: TeeTextArg): TeeText =
    DomainCopyText.Message(key, args.toList())

private fun raw(value: String): TeeTextArg = DomainCopyArg.Literal(value)

private fun nested(text: TeeText): TeeTextArg = DomainCopyArg.Nested(text)

private fun soterSpace(left: TeeText, right: TeeText): TeeText = soterMessage(
    TeeValueCopyKey.VAL_LIST_SPACE_PAIR,
    nested(left),
    nested(right),
)
