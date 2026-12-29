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

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.domain.TeeEvidenceItem
import com.eltavine.duckdetector.features.tee.domain.TeePatchState
import com.eltavine.duckdetector.features.tee.domain.TeeSignalLevel
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey

internal fun collectPolicySoftIndicators(
    artifacts: TeeScanArtifacts,
    patchState: TeePatchState,
): List<TeeEvidenceItem> {
    return buildList {
        artifacts.snapshot.errorMessage?.takeIf { it.isNotBlank() }?.let { message ->
            add(
                fact(
                    "Collector",
                    message,
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(TeeRowCopyKey.ROW_COLLECTOR, rawBody(message)),
                )
            )
        }
        artifacts.trust.issuerMismatches.filter {
            artifacts.chainValidation.verified
        }.forEach { mismatch ->
            add(
                fact(
                    "Issuer path",
                    mismatch,
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(TeeRowCopyKey.ROW_ISSUER_PATH, rawBody(mismatch)),
                )
            )
        }
        artifacts.trust.enforcedValidityIssues.filter { artifacts.chainValidation.verified }.forEach { issue ->
            add(
                fact(
                    "Certificate validity",
                    issue.summary,
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_CERTIFICATE_VALIDITY,
                        certificateValidityIssueCopy(issue),
                    ),
                )
            )
        }
        if (artifacts.strongBox.requested) {
            artifacts.strongBox.chainValidation.trust.enforcedValidityIssues.filter {
                artifacts.strongBox.chainValidation.verified
            }.forEach { issue ->
                add(
                    fact(
                        "StrongBox certificate validity",
                        issue.summary,
                        TeeSignalLevel.WARN,
                        copy = evidenceCopy(
                            TeeRowCopyKey.ROW_STRONGBOX_CERTIFICATE_VALIDITY,
                            certificateValidityIssueCopy(issue),
                        ),
                    )
                )
            }
        }
        if (artifacts.chainStructure.provisioningConsistencyIssue &&
            artifacts.chainValidation.verified) {
            add(
                fact(
                    "Provisioning layout",
                    "Provisioning info was not adjacent to the trusted attestation certificate.",
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_PROVISIONING_LAYOUT,
                        copyMessage(TeeIndicatorCopyKey.IND_PROVISIONING_LAYOUT_BODY),
                    ),
                )
            )
        }
        if (artifacts.oversizedChallenge.acceptedOversizedChallenge) {
            add(
                fact(
                    "Oversized challenge",
                    "Attestation accepted oversized challenge sizes: ${artifacts.oversizedChallenge.acceptedSizesLabel()}.",
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_OVERSIZED_CHALLENGE,
                        copyMessage(
                            TeeIndicatorCopyKey.IND_OVERSIZED_CHALLENGE_ACCEPTED_BODY,
                            rawArg(artifacts.oversizedChallenge.acceptedSizesLabel()),
                        ),
                    ),
                )
            )
        }
        artifacts.rkp.consistencyIssue?.takeIf {
            artifacts.chainValidation.verified
        }?.let { issue ->
            add(
                fact(
                    "RKP consistency",
                    issue,
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_RKP_CONSISTENCY,
                        artifacts.rkp.consistencyIssueCopy ?: rawBody(issue),
                    ),
                )
            )
        }
        rkpVerifiedBootFact(artifacts.rkp)?.takeIf { it.level == TeeSignalLevel.WARN }?.let(::add)
        if (hasLocalMassAbuseRevocation(artifacts)) {
            add(
                fact(
                    "Revocation",
                    "Built-in local revocation floor matched a certificate serial associated with mass abuse.",
                    TeeSignalLevel.WARN,
                    copy = evidenceCopy(
                        TeeRowCopyKey.ROW_REVOCATION,
                        copyMessage(TeeIndicatorCopyKey.IND_REVOCATION_MASS_ABUSE_BODY),
                    ),
                )
            )
        }
    }
}
