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
import com.eltavine.duckdetector.features.bootloader.domain.BootloaderCopyId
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
import com.eltavine.duckdetector.features.bootloader.domain.bootloaderCopy
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import com.eltavine.duckdetector.features.bootloader.presentation.model.BootloaderHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Test

class BootloaderCardCopyReachabilityTest {

    private val mapper = BootloaderCardCopyMapper()

    @Test
    fun `every copy key is reachable and mapped to the expected fact label`() {
        val reached = mutableSetOf<CopyKey>()
        fun collect(report: BootloaderReport) {
            val copy = mapper.map(report)
            collectKeys(copy.title, reached)
            collectKeys(copy.subtitle, reached)
            collectKeys(copy.verdict, reached)
            collectKeys(copy.summary, reached)
            copy.headerFacts.forEach { fact ->
                collectKeys(fact.label, reached)
                collectKeys(fact.value, reached)
            }
            (copy.stateRows + copy.attestationRows + copy.propertyRows +
                copy.consistencyRows + copy.methodRows + copy.scanRows).forEach { row ->
                collectKeys(row.label, reached)
                collectKeys(row.value, reached)
                row.detail?.let { collectKeys(it, reached) }
            }
            copy.impactItems.forEach { item -> collectKeys(item.text, reached) }
        }

        collect(BootloaderReport.loading())
        collect(BootloaderReport.failed("detail").copy(errorMessage = null))
        collect(report())
        collect(report(evidenceMode = BootloaderEvidenceMode.PROPERTIES_ONLY))
        collect(report(hardwareBacked = false))
        collect(
            report(
                state = BootloaderState.UNKNOWN,
                evidenceMode = BootloaderEvidenceMode.UNAVAILABLE,
                trustRoot = TeeTrustRoot.UNKNOWN,
                tier = TeeTier.UNKNOWN,
            ),
        )
        BootloaderState.entries.forEach { state ->
            collect(report(state = state))
        }
        TeeTrustRoot.entries.forEach { trustRoot ->
            collect(report(trustRoot = trustRoot))
        }
        TeeTier.entries.forEach { tier ->
            collect(report(tier = tier))
        }
        collect(
            report(findings = listOf(finding("boot_state", BootloaderFindingSeverity.DANGER))),
        )
        collect(
            report(
                findings = listOf(
                    finding("widevine_credential", BootloaderFindingSeverity.WARNING),
                ),
            ),
        )
        collect(
            report(findings = listOf(finding("custom_root", BootloaderFindingSeverity.WARNING))),
        )
        collect(
            report(
                deviceLocked = true,
                findings = listOf(finding("lock_state", BootloaderFindingSeverity.SAFE)),
            ),
        )
        listOf(
            "attestation_unavailable",
            "attestation_tier",
            "attestation_chain",
            "attested_boot_state",
            "attested_lock",
            "attested_boot_hash",
            "attested_boot_key",
            "vbmeta_digest_mismatch",
            "vbmeta_digest_missing",
            "boot_hash_all_zero",
            "boot_key_all_zero",
            "boot_consistency_clean",
            "widevine_property_parity",
        ).forEach { id ->
            collect(
                report(
                    findings = listOf(
                        finding(
                            id = id,
                            severity = BootloaderFindingSeverity.SAFE,
                            detail = "detail",
                        ),
                    ),
                ),
            )
        }
        BootloaderState.entries.forEach { state ->
            collect(
                report(
                    state = state,
                    findings = listOf(
                        finding(
                            id = "boot_state",
                            severity = BootloaderFindingSeverity.SAFE,
                            group = BootloaderFindingGroup.STATE,
                            detail = "detail",
                        ),
                    ),
                ),
            )
        }
        collect(
            report(
                evidenceMode = BootloaderEvidenceMode.PROPERTIES_ONLY,
                findings = listOf(
                    finding(
                        id = "boot_state",
                        severity = BootloaderFindingSeverity.SAFE,
                        group = BootloaderFindingGroup.STATE,
                        detail = "detail",
                    ),
                ),
            ),
        )
        BootloaderEvidenceMode.entries.forEach { mode ->
            collect(
                report(
                    evidenceMode = mode,
                    findings = listOf(
                        finding(
                            id = "evidence_mode",
                            severity = BootloaderFindingSeverity.SAFE,
                            group = BootloaderFindingGroup.STATE,
                            detail = "detail",
                        ),
                    ),
                ),
            )
        }
        collect(
            report(
                trustRoot = TeeTrustRoot.GOOGLE_RKP,
                findings = listOf(
                    finding(
                        id = "trust_root",
                        severity = BootloaderFindingSeverity.SAFE,
                        group = BootloaderFindingGroup.STATE,
                    ),
                ),
                methods = listOf(
                    method(BootloaderMethodKind.CERTIFICATE_TRUST, BootloaderMethodOutcome.CLEAN),
                    method(
                        BootloaderMethodKind.PROPERTY_CATALOG,
                        BootloaderMethodOutcome.CLEAN,
                        count = 8,
                        total = 20,
                    ),
                    method(
                        BootloaderMethodKind.REFLECTION_API,
                        BootloaderMethodOutcome.CLEAN,
                        count = 3,
                    ),
                    method(
                        BootloaderMethodKind.SOURCE_CONSISTENCY,
                        BootloaderMethodOutcome.WARNING,
                        count = 2,
                    ),
                    method(
                        BootloaderMethodKind.CROSS_CHECK_RULES,
                        BootloaderMethodOutcome.WARNING,
                        count = 1,
                    ),
                ),
            ),
        )
        collect(
            report(
                certificateChainValid = false,
                findings = listOf(
                    finding(
                        id = "attestation_chain",
                        severity = BootloaderFindingSeverity.DANGER,
                        group = BootloaderFindingGroup.ATTESTATION,
                    ),
                ),
                methods = listOf(
                    method(BootloaderMethodKind.CERTIFICATE_TRUST, BootloaderMethodOutcome.CLEAN),
                ),
            ),
        )
        collect(
            report(attestationChainLength = 0),
        )
        collect(
            report(
                evidenceMode = BootloaderEvidenceMode.PROPERTIES_ONLY,
                attestationChainLength = 0,
                methods = listOf(
                    method(BootloaderMethodKind.KEY_ATTESTATION, BootloaderMethodOutcome.SUPPORT),
                    method(
                        BootloaderMethodKind.CERTIFICATE_TRUST,
                        BootloaderMethodOutcome.CLEAN,
                    ),
                ),
            ),
        )
        listOf(
            BootloaderMethodOutcome.CLEAN,
            BootloaderMethodOutcome.WARNING,
            BootloaderMethodOutcome.DANGER,
            BootloaderMethodOutcome.SUPPORT,
        ).forEach { outcome ->
            listOf(
                BootloaderMethodKind.BOOT_CONSISTENCY,
                BootloaderMethodKind.WIDEVINE_CREDENTIAL,
                BootloaderMethodKind.REFLECTION_API,
                BootloaderMethodKind.GETPROP_SNAPSHOT,
                BootloaderMethodKind.NATIVE_LIBC,
                BootloaderMethodKind.RAW_BOOT_PARAMS,
                BootloaderMethodKind.SOURCE_CONSISTENCY,
                BootloaderMethodKind.CROSS_CHECK_RULES,
            ).forEach { kind ->
                collect(
                    report(
                        methods = listOf(method(kind, outcome, detail = "detail")),
                    ),
                )
            }
        }
        BootloaderMethodKind.entries.forEach { kind ->
            collect(
                report(
                    methods = listOf(method(kind, BootloaderMethodOutcome.CLEAN, detail = "detail")),
                ),
            )
        }
        BootloaderImpactKind.entries.forEach { kind ->
            collect(
                report(
                    impacts = listOf(
                        BootloaderImpact(
                            text = "impact",
                            severity = BootloaderFindingSeverity.WARNING,
                            kind = kind,
                        ),
                    ),
                ),
            )
        }
        BootloaderCopyId.entries.forEach { id ->
            val copy = bootloaderCopy(id)
            collect(
                report(
                    findings = listOf(
                        finding(
                            id = "typed_${id.name}",
                            severity = BootloaderFindingSeverity.INFO,
                            detail = "detail",
                        ).copy(
                            labelSpec = copy,
                            valueSpec = copy,
                            detailSpec = copy,
                        ),
                    ),
                    methods = listOf(
                        method(
                            BootloaderMethodKind.KEY_ATTESTATION,
                            BootloaderMethodOutcome.SUPPORT,
                            detail = "detail",
                        ).copy(detailSpec = copy),
                    ),
                ),
            )
        }

        assertEquals(
            BootloaderCopyKey.entries.toSet(),
            reached,
        )
    }
}
