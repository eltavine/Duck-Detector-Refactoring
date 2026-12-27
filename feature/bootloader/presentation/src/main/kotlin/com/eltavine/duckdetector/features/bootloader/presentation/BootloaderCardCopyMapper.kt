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

package com.eltavine.duckdetector.features.bootloader.presentation

import com.eltavine.duckdetector.capability.attestation.domain.TeeTier
import com.eltavine.duckdetector.capability.attestation.domain.TeeTrustRoot
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderEvidenceMode
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFinding
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderReport
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderStage
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderState
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderCardCopy
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderCardModel
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderHeaderFact
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderHeaderFactCopy

/**
 * Maps the Bootloader card's headline and header facts to locale-independent [UiText].
 *
 * The card keeps the canonical English fields because summaries and reports still consume them.
 * The pilot header and collapsed overview render [BootloaderCardModel.copy] instead. Decisions
 * about what to say stay here with the typed report; choosing words for a locale happens in the
 * feature's UI resources.
 */
internal class BootloaderCardCopyMapper {

    fun map(report: BootloaderReport): BootloaderCardCopy {
        return BootloaderCardCopy(
            title = UiText.Message(BootloaderCopyKey.TITLE),
            subtitle = buildSubtitle(report),
            verdict = buildVerdict(report),
            summary = buildSummary(report),
            headerFacts = buildHeaderFacts(report),
        )
    }

    private fun buildSubtitle(report: BootloaderReport): UiText {
        return when (report.stage) {
            BootloaderStage.LOADING -> UiText.Message(BootloaderCopyKey.SUBTITLE_LOADING)
            BootloaderStage.FAILED -> UiText.Message(BootloaderCopyKey.SUBTITLE_FAILED)
            BootloaderStage.READY -> UiText.Message(
                key = BootloaderCopyKey.SUBTITLE_READY,
                args = listOf(
                    TextArg.Count(report.checkedPropertyCount.toLong()),
                    TextArg.Count(report.attestationChainLength.toLong()),
                    TextArg.Count(report.consistencyFindingCount.toLong()),
                ),
            )
        }
    }

    private fun buildVerdict(report: BootloaderReport): UiText {
        return when (report.stage) {
            BootloaderStage.LOADING -> UiText.Message(BootloaderCopyKey.VERDICT_LOADING)
            BootloaderStage.FAILED -> UiText.Message(BootloaderCopyKey.VERDICT_FAILED)
            BootloaderStage.READY -> when {
                report.dangerFindings.isNotEmpty() -> UiText.Plural(
                    key = BootloaderCopyKey.VERDICT_CRITICAL,
                    count = report.dangerFindings.size.toLong(),
                    args = listOf(TextArg.Count(report.dangerFindings.size.toLong())),
                )

                report.warningFindings.isNotEmpty() -> if (report.warningFindings.areWidevineOnly()) {
                    UiText.Plural(
                        key = BootloaderCopyKey.VERDICT_DRM_REVIEW,
                        count = report.warningFindings.size.toLong(),
                        args = listOf(TextArg.Count(report.warningFindings.size.toLong())),
                    )
                } else {
                    UiText.Plural(
                        key = BootloaderCopyKey.VERDICT_BOOT_REVIEW,
                        count = report.warningFindings.size.toLong(),
                        args = listOf(TextArg.Count(report.warningFindings.size.toLong())),
                    )
                }

                report.state == BootloaderState.VERIFIED &&
                    report.evidenceMode == BootloaderEvidenceMode.ATTESTATION ->
                    UiText.Message(BootloaderCopyKey.VERDICT_LOCKED_ATTESTED)

                report.state == BootloaderState.VERIFIED ->
                    UiText.Message(BootloaderCopyKey.VERDICT_LOCKED_BY_PROPERTIES)

                report.state == BootloaderState.LOCKED_UNKNOWN ->
                    UiText.Message(BootloaderCopyKey.VERDICT_LOCKED_WITHOUT_PROOF)

                report.state == BootloaderState.UNKNOWN ->
                    UiText.Message(BootloaderCopyKey.VERDICT_INCONCLUSIVE)

                else -> stateValue(report.state)
            }
        }
    }

    private fun buildSummary(report: BootloaderReport): UiText {
        return when (report.stage) {
            BootloaderStage.LOADING -> UiText.Message(BootloaderCopyKey.SUMMARY_LOADING)
            BootloaderStage.FAILED -> report.errorMessage?.let(UiText::Literal)
                ?: UiText.Message(BootloaderCopyKey.SUMMARY_FAILED)

            BootloaderStage.READY -> when {
                report.dangerFindings.isNotEmpty() ->
                    UiText.Message(BootloaderCopyKey.SUMMARY_DANGER)

                report.warningFindings.isNotEmpty() ->
                    UiText.Message(BootloaderCopyKey.SUMMARY_WARNING)

                report.evidenceMode == BootloaderEvidenceMode.PROPERTIES_ONLY ->
                    UiText.Message(BootloaderCopyKey.SUMMARY_PROPERTIES_ONLY)

                report.evidenceMode == BootloaderEvidenceMode.UNAVAILABLE ->
                    UiText.Message(BootloaderCopyKey.SUMMARY_UNAVAILABLE)

                else -> UiText.Message(BootloaderCopyKey.SUMMARY_CLEAN)
            }
        }
    }

    private fun buildHeaderFacts(report: BootloaderReport): List<BootloaderHeaderFactCopy> {
        return when (report.stage) {
            BootloaderStage.LOADING -> placeholderFacts(BootloaderCopyKey.VALUE_PENDING)
            BootloaderStage.FAILED -> placeholderFacts(BootloaderCopyKey.VALUE_ERROR)
            BootloaderStage.READY -> listOf(
                headerFact(BootloaderHeaderFact.STATE, stateValue(report.state)),
                headerFact(BootloaderHeaderFact.PROOF, proofValue(report.evidenceMode)),
                headerFact(BootloaderHeaderFact.TIER, tierValue(report.tier)),
                headerFact(BootloaderHeaderFact.TRUST, trustValue(report.trustRoot)),
            )
        }
    }

    private fun placeholderFacts(value: BootloaderCopyKey): List<BootloaderHeaderFactCopy> {
        return listOf(
            headerFact(BootloaderHeaderFact.STATE, UiText.Message(value)),
            headerFact(BootloaderHeaderFact.PROOF, UiText.Message(value)),
            headerFact(BootloaderHeaderFact.TIER, UiText.Message(value)),
            headerFact(BootloaderHeaderFact.TRUST, UiText.Message(value)),
        )
    }

    private fun headerFact(
        fact: BootloaderHeaderFact,
        value: UiText,
    ): BootloaderHeaderFactCopy {
        return BootloaderHeaderFactCopy(
            fact = fact,
            label = UiText.Message(
                when (fact) {
                    BootloaderHeaderFact.STATE -> BootloaderCopyKey.FACT_STATE
                    BootloaderHeaderFact.PROOF -> BootloaderCopyKey.FACT_PROOF
                    BootloaderHeaderFact.TIER -> BootloaderCopyKey.FACT_TIER
                    BootloaderHeaderFact.TRUST -> BootloaderCopyKey.FACT_TRUST
                },
            ),
            value = value,
        )
    }

    private fun stateValue(state: BootloaderState): UiText {
        val key = when (state) {
            BootloaderState.VERIFIED -> BootloaderCopyKey.STATE_VERIFIED
            BootloaderState.SELF_SIGNED -> BootloaderCopyKey.STATE_CUSTOM
            BootloaderState.UNLOCKED -> BootloaderCopyKey.STATE_UNLOCKED
            BootloaderState.FAILED_VERIFICATION -> BootloaderCopyKey.STATE_FAILED
            BootloaderState.LOCKED_UNKNOWN -> BootloaderCopyKey.STATE_LOCKED_UNKNOWN
            BootloaderState.UNKNOWN -> BootloaderCopyKey.STATE_UNKNOWN
        }
        return UiText.Message(key)
    }

    private fun proofValue(mode: BootloaderEvidenceMode): UiText {
        val key = when (mode) {
            BootloaderEvidenceMode.ATTESTATION -> BootloaderCopyKey.PROOF_ATTESTATION
            BootloaderEvidenceMode.PROPERTIES_ONLY -> BootloaderCopyKey.PROOF_PROPERTIES
            BootloaderEvidenceMode.UNAVAILABLE -> BootloaderCopyKey.PROOF_UNAVAILABLE
        }
        return UiText.Message(key)
    }

    private fun tierValue(tier: TeeTier): UiText {
        val key = when (tier) {
            TeeTier.STRONGBOX -> BootloaderCopyKey.TIER_STRONGBOX
            TeeTier.TEE -> BootloaderCopyKey.TIER_TEE
            TeeTier.SOFTWARE -> BootloaderCopyKey.TIER_SOFTWARE
            TeeTier.NONE -> BootloaderCopyKey.TIER_NONE
            TeeTier.UNKNOWN -> BootloaderCopyKey.TIER_UNKNOWN
        }
        return UiText.Message(key)
    }

    private fun trustValue(trustRoot: TeeTrustRoot): UiText {
        val key = when (trustRoot) {
            TeeTrustRoot.GOOGLE -> BootloaderCopyKey.TRUST_GOOGLE
            TeeTrustRoot.GOOGLE_RKP -> BootloaderCopyKey.TRUST_RKP
            TeeTrustRoot.AOSP -> BootloaderCopyKey.TRUST_AOSP
            TeeTrustRoot.FACTORY -> BootloaderCopyKey.TRUST_FACTORY
            TeeTrustRoot.UNKNOWN -> BootloaderCopyKey.TRUST_UNKNOWN
        }
        return UiText.Message(key)
    }

    private fun List<BootloaderFinding>.areWidevineOnly(): Boolean =
        isNotEmpty() && all { finding -> finding.id.startsWith(WIDEVINE_FINDING_PREFIX) }
}
