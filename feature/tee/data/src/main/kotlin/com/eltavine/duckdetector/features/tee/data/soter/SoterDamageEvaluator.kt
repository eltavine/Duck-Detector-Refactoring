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

package com.eltavine.duckdetector.features.tee.data.soter

import com.eltavine.duckdetector.features.tee.domain.TeeSoterAnomaly
import com.eltavine.duckdetector.features.tee.domain.TeeSoterState

class SoterDamageEvaluator {

    fun evaluate(
        serviceReachable: Boolean,
        keyPrepared: Boolean,
        signSessionAvailable: Boolean,
        errorMessage: String?,
        abnormalEnvironment: Boolean = false,
        anomalies: List<TeeSoterAnomaly> = emptyList(),
        preparationUnavailable: Boolean = false,
        cleanupUnavailable: Boolean = false,
        environmentCheckFailure: String? = null,
    ): TeeSoterState {
        val available = serviceReachable && keyPrepared && signSessionAvailable && !preparationUnavailable
        // Preserve the established functional verdict after the service is reachable.
        // Coverage describes why a check could not complete; it does not waive failure.
        val damaged = serviceReachable && !available
        val environmentCheckUnavailable = environmentCheckFailure != null
        val baseOutcome = when {
            preparationUnavailable -> "Soter key preparation failed after the Treble service became reachable."
            available && cleanupUnavailable -> "Soter checks succeeded, but AuthKey cleanup was unavailable."
            available -> "Soter checks succeeded: Treble service was reachable and ASK/AuthKey/initSigh all succeeded."
            abnormalEnvironment ->
                "Abnormal Soter environment: Simplified Chinese locale on a likely Soter-supporting device, but PackageManager could not resolve com.tencent.soter.soterserver and no biometric authentication was available."
            !serviceReachable && environmentCheckUnavailable ->
                "Soter check skipped because the Treble service was not reachable; environment check unavailable ($environmentCheckFailure)."
            !serviceReachable -> "Soter check skipped because the Treble service was not reachable."
            errorMessage != null -> withSoterHint(errorMessage)
            !keyPrepared -> "Soter key preparation failed after the Treble service became reachable."
            else -> "Soter signing session initialization failed after the Treble service became reachable."
        }
        val outcome = if (environmentCheckUnavailable && serviceReachable) {
            "${baseOutcome.trimEnd('.')}. Environment check unavailable ($environmentCheckFailure)."
        } else {
            baseOutcome
        }
        val replyReview = anomalies.joinToString(separator = "; ") { it.detail }
        val summary = when {
            anomalies.isEmpty() -> outcome
            available -> "Soter ASK/AuthKey/initSigh calls succeeded, but the replies need review: $replyReview."
            else -> "${outcome.trimEnd('.')}. Replies need review: $replyReview."
        }
        return TeeSoterState(
            serviceReachable = serviceReachable,
            keyPrepared = keyPrepared,
            signSessionAvailable = signSessionAvailable,
            available = available,
            damaged = damaged,
            coverageLimited = preparationUnavailable || cleanupUnavailable || environmentCheckUnavailable,
            abnormalEnvironment = abnormalEnvironment,
            environmentCheckUnavailable = environmentCheckUnavailable,
            environmentCheckFailure = environmentCheckFailure,
            anomalies = anomalies,
            summary = listOfNotNull(summary, errorMessage?.takeIf { it.isNotBlank() && outcome != withSoterHint(it) }).joinToString("\n"),
        )
    }

    private fun withSoterHint(message: String): String =
        if (message.contains("soter", ignoreCase = true)) message else "Soter check: $message"
}
