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
import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderEvidenceMode
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFinding
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingGroup
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderFindingSeverity
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderImpact
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderImpactKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodKind
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodOutcome
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderMethodResult
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderReport
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderStage
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderState
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Test

class BootloaderCardCopyHeadlineTest {

    private val mapper = BootloaderCardCopyMapper()

    @Test
    fun `loading report describes pending headline and all four placeholder facts`() {
        val copy = mapper.map(BootloaderReport.loading())

        assertEquals(UiText.Message(BootloaderCopyKey.TITLE), copy.title)
        assertEquals(UiText.Message(BootloaderCopyKey.SUBTITLE_LOADING), copy.subtitle)
        assertEquals(UiText.Message(BootloaderCopyKey.VERDICT_LOADING), copy.verdict)
        assertEquals(UiText.Message(BootloaderCopyKey.SUMMARY_LOADING), copy.summary)
        assertEquals(
            listOf(
                BootloaderHeaderFact.STATE,
                BootloaderHeaderFact.PROOF,
                BootloaderHeaderFact.TIER,
                BootloaderHeaderFact.TRUST,
            ),
            copy.headerFacts.map { fact -> fact.fact },
        )
        copy.headerFacts.forEach { fact ->
            assertEquals(UiText.Message(expectedFactLabel(fact.fact)), fact.label)
            assertEquals(UiText.Message(BootloaderCopyKey.VALUE_PENDING), fact.value)
        }
    }

    @Test
    fun `failed report keeps a raw error message literal and otherwise falls back to copy`() {
        val withMessage = mapper.map(BootloaderReport.failed("native bridge unavailable"))
        val withoutMessage = mapper.map(BootloaderReport.failed("detail").copy(errorMessage = null))

        assertEquals(UiText.Message(BootloaderCopyKey.SUBTITLE_FAILED), withMessage.subtitle)
        assertEquals(UiText.Message(BootloaderCopyKey.VERDICT_FAILED), withMessage.verdict)
        assertEquals(UiText.Literal("native bridge unavailable"), withMessage.summary)
        assertEquals(UiText.Message(BootloaderCopyKey.SUMMARY_FAILED), withoutMessage.summary)
        withoutMessage.headerFacts.forEach { fact ->
            assertEquals(UiText.Message(BootloaderCopyKey.VALUE_ERROR), fact.value)
        }
    }

    @Test
    fun `ready report passes typed counts as positional arguments`() {
        val copy = mapper.map(
            report(
                checkedPropertyCount = 8,
                attestationChainLength = 2,
                consistencyFindingCount = 3,
            ),
        )

        assertEquals(
            UiText.Message(
                key = BootloaderCopyKey.SUBTITLE_READY,
                args = listOf(TextArg.Count(8), TextArg.Count(2), TextArg.Count(3)),
            ),
            copy.subtitle,
        )
        assertEquals(UiText.Message(BootloaderCopyKey.VERDICT_LOCKED_ATTESTED), copy.verdict)
        assertEquals(UiText.Message(BootloaderCopyKey.SUMMARY_CLEAN), copy.summary)
        assertEquals(
            listOf(
                BootloaderCopyKey.STATE_VERIFIED,
                BootloaderCopyKey.PROOF_ATTESTATION,
                BootloaderCopyKey.TIER_TEE,
                BootloaderCopyKey.TRUST_GOOGLE,
            ),
            copy.headerFacts.map { fact -> (fact.value as UiText.Message).key },
        )
    }

    @Test
    fun `danger findings dominate the verdict and summary`() {
        val copy = mapper.map(
            report(
                findings = listOf(
                    finding("boot_state", BootloaderFindingSeverity.DANGER),
                    finding("widevine_credential", BootloaderFindingSeverity.WARNING),
                ),
            ),
        )

        assertEquals(
            UiText.Plural(BootloaderCopyKey.VERDICT_CRITICAL, 1, listOf(TextArg.Count(1))),
            copy.verdict,
        )
        assertEquals(UiText.Message(BootloaderCopyKey.SUMMARY_DANGER), copy.summary)
    }

    @Test
    fun `warning verdict distinguishes Widevine-only signals from boot signals`() {
        val drmOnly = mapper.map(
            report(
                findings = listOf(
                    finding("widevine_credential", BootloaderFindingSeverity.WARNING),
                    finding("widevine_property_parity", BootloaderFindingSeverity.WARNING),
                ),
            ),
        )
        val bootSignal = mapper.map(
            report(
                findings = listOf(
                    finding("widevine_credential", BootloaderFindingSeverity.WARNING),
                    finding("custom_root", BootloaderFindingSeverity.WARNING),
                ),
            ),
        )

        assertEquals(
            UiText.Plural(BootloaderCopyKey.VERDICT_DRM_REVIEW, 2, listOf(TextArg.Count(2))),
            drmOnly.verdict,
        )
        assertEquals(
            UiText.Plural(BootloaderCopyKey.VERDICT_BOOT_REVIEW, 2, listOf(TextArg.Count(2))),
            bootSignal.verdict,
        )
        assertEquals(UiText.Message(BootloaderCopyKey.SUMMARY_WARNING), drmOnly.summary)
        assertEquals(UiText.Message(BootloaderCopyKey.SUMMARY_WARNING), bootSignal.summary)
    }

    @Test
    fun `ready verdict and summary follow state and evidence mode`() {
        val propertiesOnly = mapper.map(
            report(
                state = BootloaderState.VERIFIED,
                evidenceMode = BootloaderEvidenceMode.PROPERTIES_ONLY,
                trustRoot = TeeTrustRoot.GOOGLE_RKP,
                tier = TeeTier.STRONGBOX,
            ),
        )
        val unavailable = mapper.map(
            report(
                state = BootloaderState.UNKNOWN,
                evidenceMode = BootloaderEvidenceMode.UNAVAILABLE,
                trustRoot = TeeTrustRoot.UNKNOWN,
                tier = TeeTier.UNKNOWN,
            ),
        )
        val lockedUnknown = mapper.map(
            report(state = BootloaderState.LOCKED_UNKNOWN),
        )

        assertEquals(
            UiText.Message(BootloaderCopyKey.VERDICT_LOCKED_BY_PROPERTIES),
            propertiesOnly.verdict,
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.SUMMARY_PROPERTIES_ONLY),
            propertiesOnly.summary,
        )
        assertEquals(
            listOf(
                BootloaderCopyKey.STATE_VERIFIED,
                BootloaderCopyKey.PROOF_PROPERTIES,
                BootloaderCopyKey.TIER_STRONGBOX,
                BootloaderCopyKey.TRUST_RKP,
            ),
            propertiesOnly.headerFacts.map { fact -> (fact.value as UiText.Message).key },
        )
        assertEquals(UiText.Message(BootloaderCopyKey.VERDICT_INCONCLUSIVE), unavailable.verdict)
        assertEquals(
            UiText.Message(BootloaderCopyKey.SUMMARY_UNAVAILABLE),
            unavailable.summary,
        )
        assertEquals(
            listOf(
                BootloaderCopyKey.STATE_UNKNOWN,
                BootloaderCopyKey.PROOF_UNAVAILABLE,
                BootloaderCopyKey.TIER_UNKNOWN,
                BootloaderCopyKey.TRUST_UNKNOWN,
            ),
            unavailable.headerFacts.map { fact -> (fact.value as UiText.Message).key },
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.VERDICT_LOCKED_WITHOUT_PROOF),
            lockedUnknown.verdict,
        )
    }
}
