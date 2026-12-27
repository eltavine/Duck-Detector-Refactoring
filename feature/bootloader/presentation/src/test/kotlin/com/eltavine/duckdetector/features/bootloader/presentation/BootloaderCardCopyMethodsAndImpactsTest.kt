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

class BootloaderCardCopyMethodsAndImpactsTest {

    private val mapper = BootloaderCardCopyMapper()

    @Test
    fun `counted summaries and certificate states use typed message arguments`() {
        val copy = mapper.map(
            report(
                trustRoot = TeeTrustRoot.GOOGLE_RKP,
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
                        BootloaderMethodKind.GETPROP_SNAPSHOT,
                        BootloaderMethodOutcome.CLEAN,
                        count = 4,
                    ),
                    method(
                        BootloaderMethodKind.NATIVE_LIBC,
                        BootloaderMethodOutcome.CLEAN,
                        count = 5,
                    ),
                    method(
                        BootloaderMethodKind.RAW_BOOT_PARAMS,
                        BootloaderMethodOutcome.CLEAN,
                        count = 6,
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

        assertEquals(
            UiText.Message(BootloaderCopyKey.VALUE_TRUST_GOOGLE_RKP),
            copy.methodRows[0].value,
        )
        assertEquals(
            UiText.Message(
                BootloaderCopyKey.SUMMARY_CATALOG_OBSERVED,
                args = listOf(TextArg.Count(8), TextArg.Count(20)),
            ),
            copy.methodRows[1].value,
        )
        copy.methodRows.subList(2, 6).forEachIndexed { index, row ->
            assertEquals(
                UiText.Message(
                    BootloaderCopyKey.SUMMARY_HITS,
                    args = listOf(TextArg.Count((index + 3).toLong())),
                ),
                row.value,
            )
        }
        assertEquals(
            UiText.Message(
                BootloaderCopyKey.SUMMARY_MISMATCHES,
                args = listOf(TextArg.Count(2)),
            ),
            copy.methodRows[6].value,
        )
        assertEquals(
            UiText.Message(
                BootloaderCopyKey.SUMMARY_FINDINGS,
                args = listOf(TextArg.Count(1)),
            ),
            copy.methodRows[7].value,
        )

        val invalidChain = mapper.map(
            report(
                certificateChainValid = false,
                methods = listOf(
                    method(BootloaderMethodKind.CERTIFICATE_TRUST, BootloaderMethodOutcome.WARNING),
                ),
            ),
        )
        assertEquals(
            UiText.Message(BootloaderCopyKey.VALUE_INVALID),
            invalidChain.methodRows.single().value,
        )
    }

    @Test
    fun `typed methods and impacts map outcomes to fixed copy without parsing summaries`() {
        val copy = mapper.map(
            report(
                tier = TeeTier.STRONGBOX,
                methods = listOf(
                    method(BootloaderMethodKind.KEY_ATTESTATION, BootloaderMethodOutcome.CLEAN)
                        .copy(summary = "arbitrary native summary", detail = "raw detail"),
                    method(BootloaderMethodKind.CERTIFICATE_TRUST, BootloaderMethodOutcome.CLEAN)
                        .copy(summary = "Chain verified"),
                    method(BootloaderMethodKind.BOOT_CONSISTENCY, BootloaderMethodOutcome.DANGER)
                        .copy(summary = "arbitrary consistency summary"),
                    method(
                        BootloaderMethodKind.PROPERTY_CATALOG,
                        BootloaderMethodOutcome.CLEAN,
                        detail = "raw catalog detail",
                    ),
                    method(
                        BootloaderMethodKind.REFLECTION_API,
                        BootloaderMethodOutcome.SUPPORT,
                        detail = "raw reflection detail",
                    ),
                    method(BootloaderMethodKind.SOURCE_CONSISTENCY, BootloaderMethodOutcome.CLEAN),
                    method(BootloaderMethodKind.WIDEVINE_CREDENTIAL, BootloaderMethodOutcome.WARNING),
                ),
                impacts = listOf(
                    BootloaderImpact(
                        text = "arbitrary unlocked text",
                        severity = BootloaderFindingSeverity.DANGER,
                        kind = BootloaderImpactKind.UNLOCKED,
                    ),
                    BootloaderImpact(
                        text = "native diagnostic fallback",
                        severity = BootloaderFindingSeverity.INFO,
                    ),
                ),
            ),
        )

        val attestation = copy.methodRows[0]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_KEY_ATTESTATION), attestation.label)
        assertEquals(UiText.Message(BootloaderCopyKey.TIER_STRONGBOX), attestation.value)
        assertEquals(UiText.Literal("raw detail"), attestation.detail)

        val certificate = copy.methodRows[1]
        assertEquals(UiText.Message(BootloaderCopyKey.METHOD_CERTIFICATE_TRUST), certificate.label)
        assertEquals(UiText.Message(BootloaderCopyKey.TRUST_GOOGLE), certificate.value)

        val consistency = copy.methodRows[2]
        assertEquals(UiText.Message(BootloaderCopyKey.METHOD_BOOT_CONSISTENCY), consistency.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_ANOMALY), consistency.value)

        val catalog = copy.methodRows[3]
        assertEquals(UiText.Message(BootloaderCopyKey.METHOD_PROPERTY_CATALOG), catalog.label)
        assertEquals(UiText.Literal("Summary"), catalog.value)
        assertEquals(UiText.Message(BootloaderCopyKey.DETAIL_METHOD_PROPERTY_CATALOG), catalog.detail)

        val reflection = copy.methodRows[4]
        assertEquals(UiText.Message(BootloaderCopyKey.METHOD_REFLECTION_API), reflection.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_UNAVAILABLE), reflection.value)
        assertEquals(UiText.Message(BootloaderCopyKey.DETAIL_METHOD_REFLECTION_API), reflection.detail)

        val source = copy.methodRows[5]
        assertEquals(UiText.Message(BootloaderCopyKey.METHOD_SOURCE_CONSISTENCY), source.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_ALIGNED), source.value)

        val widevine = copy.methodRows[6]
        assertEquals(UiText.Message(BootloaderCopyKey.ROW_WIDEVINE_CREDENTIAL), widevine.label)
        assertEquals(UiText.Message(BootloaderCopyKey.VALUE_NEEDS_REVIEW), widevine.value)

        assertEquals(UiText.Message(BootloaderCopyKey.IMPACT_UNLOCKED), copy.impactItems[0].text)
        assertEquals(DetectorStatus.danger(), copy.impactItems[0].status)
        assertEquals(UiText.Literal("native diagnostic fallback"), copy.impactItems[1].text)
        assertEquals(DetectorStatus.info(com.eltavine.duckdetector.core.evidence.InfoKind.SUPPORT), copy.impactItems[1].status)
    }
}
