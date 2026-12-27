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

class BootloaderCardCopyRowsTest {

    private val mapper = BootloaderCardCopyMapper()

    @Test
    fun `canonical headline remains available alongside the copy descriptor`() {
        val model = BootloaderCardModelMapper().map(
            report(checkedPropertyCount = 8, attestationChainLength = 2),
        )

        assertEquals("Bootloader", model.title)
        assertEquals("Locked and attested verified", model.verdict)
        assertEquals(UiText.Message(BootloaderCopyKey.TITLE), model.copy.title)
    }

    @Test
    fun `typed findings localize known rows and keep raw evidence literals`() {
        val copy = mapper.map(
            report(
                state = BootloaderState.UNLOCKED,
                evidenceMode = BootloaderEvidenceMode.PROPERTIES_ONLY,
                trustRoot = TeeTrustRoot.GOOGLE_RKP,
                tier = TeeTier.STRONGBOX,
                attestationChainLength = 0,
                findings = listOf(
                    finding(
                        id = "boot_state",
                        severity = BootloaderFindingSeverity.DANGER,
                        group = BootloaderFindingGroup.STATE,
                        detail = "detail",
                    ),
                    finding(
                        id = "evidence_mode",
                        severity = BootloaderFindingSeverity.WARNING,
                        group = BootloaderFindingGroup.STATE,
                        detail = "detail",
                    ),
                    finding(
                        id = "lock_state",
                        severity = BootloaderFindingSeverity.WARNING,
                        group = BootloaderFindingGroup.STATE,
                    ),
                    finding(
                        id = "trust_root",
                        severity = BootloaderFindingSeverity.SAFE,
                        group = BootloaderFindingGroup.STATE,
                        detail = "raw trust detail",
                    ),
                    finding(
                        id = "attestation_unavailable",
                        severity = BootloaderFindingSeverity.INFO,
                        group = BootloaderFindingGroup.ATTESTATION,
                        detail = "native bridge unavailable",
                    ),
                    finding(
                        id = "attestation_tier",
                        severity = BootloaderFindingSeverity.INFO,
                        group = BootloaderFindingGroup.ATTESTATION,
                    ),
                    finding(
                        id = "attestation_chain",
                        severity = BootloaderFindingSeverity.INFO,
                        group = BootloaderFindingGroup.ATTESTATION,
                    ),
                    finding(
                        id = "vbmeta_digest_mismatch",
                        severity = BootloaderFindingSeverity.DANGER,
                        group = BootloaderFindingGroup.CONSISTENCY,
                    ),
                    finding(
                        id = "boot_hash_all_zero",
                        severity = BootloaderFindingSeverity.DANGER,
                        group = BootloaderFindingGroup.CONSISTENCY,
                    ),
                    finding(
                        id = "widevine_property_parity",
                        severity = BootloaderFindingSeverity.WARNING,
                        group = BootloaderFindingGroup.CONSISTENCY,
                    ),
                ),
            ).copy(
                errorMessage = "native bridge unavailable",
                deviceLocked = false,
            ),
        )

        val bootState = copy.stateRows[0]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_BOOT_STATE), bootState.label)
        assertEquals(UiText.Message(BootloaderCopyKey.STATE_UNLOCKED), bootState.value)
        assertEquals(UiText.Message(BootloaderCopyKey.DETAIL_STATE_UNLOCKED), bootState.detail)
        assertEquals(DetectorStatus.danger(), bootState.status)

        val evidenceMode = copy.stateRows[1]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_EVIDENCE_SOURCE), evidenceMode.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_EVIDENCE_PROPERTIES), evidenceMode.value)
        assertEquals(UiText.Message(BootloaderCopyKey.DETAIL_EVIDENCE_PROPERTIES), evidenceMode.detail)

        val lockState = copy.stateRows[2]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_LOCK_STATE), lockState.label)
        assertEquals(UiText.Message(BootloaderCopyKey.STATE_UNLOCKED), lockState.value)
        assertEquals(null, lockState.detail)

        val trustRoot = copy.stateRows[3]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_TRUST_ROOT), trustRoot.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_TRUST_GOOGLE_RKP), trustRoot.value)
        assertEquals(UiText.Literal("raw trust detail"), trustRoot.detail)

        val unavailable = copy.attestationRows[0]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_KEY_ATTESTATION), unavailable.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_UNAVAILABLE), unavailable.value)
        assertEquals(UiText.Literal("native bridge unavailable"), unavailable.detail)

        val tier = copy.attestationRows[1]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_ATTESTATION_TIER), tier.label)
        assertEquals(UiText.Message(BootloaderCopyKey.TIER_STRONGBOX), tier.value)
        assertEquals(null, tier.detail)

        val chain = copy.attestationRows[2]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_CERTIFICATE_CHAIN), chain.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_VALID), chain.value)

        val digest = copy.consistencyRows[0]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_ATTESTED_HASH_VS_VBMETA_DIGEST), digest.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_MISMATCH), digest.value)
        assertEquals(DetectorStatus.danger(), digest.status)

        val allZero = copy.consistencyRows[1]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_ATTESTED_BOOT_HASH), allZero.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_ALL_ZEROS), allZero.value)

        val widevine = copy.consistencyRows[2]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_WIDEVINE_PARITY), widevine.label)
        assertEquals(UiText.Literal("Observed"), widevine.value)
        assertEquals(DetectorStatus.warning(), widevine.status)
    }

    @Test
    fun `typed report fields preserve original header and row semantics`() {
        val copy = mapper.map(
            report(
                state = BootloaderState.VERIFIED,
                evidenceMode = BootloaderEvidenceMode.PROPERTIES_ONLY,
                trustRoot = TeeTrustRoot.GOOGLE_RKP,
                tier = TeeTier.TEE,
                deviceLocked = true,
                certificateChainValid = false,
                keyPairGenerationFailure = true,
                findings = listOf(
                    finding(
                        "boot_state",
                        BootloaderFindingSeverity.SAFE,
                        BootloaderFindingGroup.STATE,
                        detail = "detail",
                    ),
                    finding(
                        "evidence_mode",
                        BootloaderFindingSeverity.SAFE,
                        BootloaderFindingGroup.STATE,
                        detail = "detail",
                    ),
                    finding(
                        "lock_state",
                        BootloaderFindingSeverity.SAFE,
                        BootloaderFindingGroup.STATE,
                    ),
                    finding(
                        "trust_root",
                        BootloaderFindingSeverity.SAFE,
                        BootloaderFindingGroup.STATE,
                    ),
                    finding(
                        "attestation_unavailable",
                        BootloaderFindingSeverity.DANGER,
                        BootloaderFindingGroup.ATTESTATION,
                        detail = "detail",
                    ),
                    finding(
                        "attestation_chain",
                        BootloaderFindingSeverity.DANGER,
                        BootloaderFindingGroup.ATTESTATION,
                    ),
                    finding(
                        "boot_consistency_clean",
                        BootloaderFindingSeverity.SAFE,
                        BootloaderFindingGroup.CONSISTENCY,
                    ),
                ),
            ),
        )

        assertEquals(
            listOf(
                BootloaderCopyKey.STATE_VERIFIED,
                BootloaderCopyKey.PROOF_PROPERTIES,
                BootloaderCopyKey.TIER_TEE,
                BootloaderCopyKey.TRUST_RKP,
            ),
            copy.headerFacts.map { fact -> (fact.value as UiText.Message).key },
        )
        assertEquals(
            listOf(
                BootloaderCopyKey.STATE_LOCKED_BY_PROPERTIES,
                BootloaderCopyKey.VALUE_EVIDENCE_PROPERTIES,
                BootloaderCopyKey.VALUE_LOCKED,
                BootloaderCopyKey.VALUE_TRUST_GOOGLE_RKP,
            ),
            copy.stateRows.map { row -> (row.value as UiText.Message).key },
        )
        assertEquals(
            listOf(BootloaderCopyKey.VALUE_FAILED, BootloaderCopyKey.VALUE_BROKEN),
            copy.attestationRows.map { row -> (row.value as UiText.Message).key },
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.VALUE_ALIGNED),
            copy.consistencyRows.single().value,
        )

        val notCompared = mapper.map(
            report(
                findings = listOf(
                    finding(
                        "boot_consistency_clean",
                        BootloaderFindingSeverity.INFO,
                        BootloaderFindingGroup.CONSISTENCY,
                    ),
                    finding(
                        "attestation_chain",
                        BootloaderFindingSeverity.SAFE,
                        BootloaderFindingGroup.ATTESTATION,
                    ),
                    finding(
                        "lock_state",
                        BootloaderFindingSeverity.SAFE,
                        BootloaderFindingGroup.STATE,
                    ),
                ),
            ),
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.VALUE_NOT_COMPARED),
            notCompared.consistencyRows.single().value,
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.VALUE_VALID),
            notCompared.attestationRows.single().value,
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.STATE_UNKNOWN),
            notCompared.stateRows.single().value,
        )

        val selfSigned = mapper.map(
            report(
                state = BootloaderState.SELF_SIGNED,
                findings = listOf(
                    finding(
                        "boot_state",
                        BootloaderFindingSeverity.WARNING,
                        BootloaderFindingGroup.STATE,
                    ),
                ),
            ),
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.STATE_CUSTOM),
            selfSigned.headerFacts.first().value,
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.VALUE_SELF_SIGNED),
            selfSigned.stateRows.single().value,
        )

        val lockedUnknown = mapper.map(
            report(
                state = BootloaderState.LOCKED_UNKNOWN,
                findings = listOf(
                    finding(
                        "boot_state",
                        BootloaderFindingSeverity.WARNING,
                        BootloaderFindingGroup.STATE,
                    ),
                ),
            ),
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.STATE_LOCKED_UNKNOWN),
            lockedUnknown.headerFacts.first().value,
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.VALUE_LOCKED_STATE_UNKNOWN),
            lockedUnknown.stateRows.single().value,
        )
    }
}
