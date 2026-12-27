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
package com.eltavine.duckdetector.features.customrom.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CustomRomCardCopyHeaderImpactTest {
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val romLabels = listOf(
        CustomRomCopyKey.LABEL_ROMS,
        CustomRomCopyKey.LABEL_BUILD,
        CustomRomCopyKey.LABEL_RUNTIME,
        CustomRomCopyKey.LABEL_NATIVE,
    )

    @Test
    fun readyHeaderFactsUseLiteralCountsAndFixedNoneOrOverflowValues() {
        val clean = copyOf(readyReport()).headerFacts
        romLabels.forEach { label ->
            val fact = clean.factFor(label)
            fact.value.assertMessage(CustomRomCopyKey.VALUE_NONE)
            assertEquals(DetectorStatus.allClear(), fact.status)
        }
        val findings = List(1) { CustomRomFinding("ro.build", "rom", "value") }
        val copy = copyOf(
            readyReport(
                detectedRoms = listOf("LineageOS", "PixelExperience", "crDroid"),
                propertyFindings = findings,
                buildFindings = findings,
                modificationFindings = listOf(CustomRomModificationFinding("c", "s", "sum", "d")),
                packageFindings = findings,
                serviceFindings = findings,
                reflectionFindings = findings,
                platformFileFindings = findings,
                resourceInjectionFindings = findings,
                recoveryScripts = listOf("/system/etc/init/hw/init.rom.rc"),
                policyFindings = findings,
                overlayFindings = findings,
                symbolFindings = findings,
            ),
        )
        val roms = copy.headerFacts.factFor(CustomRomCopyKey.LABEL_ROMS)
        roms.value.assertMessage(
            CustomRomCopyKey.VALUE_ROM_OVERFLOW,
            TextArg.Literal("LineageOS/PixelExperience"),
            TextArg.Count(1),
        )
        assertEquals(DetectorStatus.warning(), roms.status)
        copy.headerFacts.factFor(CustomRomCopyKey.LABEL_BUILD).apply {
            value.assertLiteral("3")
            assertEquals(DetectorStatus.warning(), status)
        }
        copy.headerFacts.factFor(CustomRomCopyKey.LABEL_RUNTIME).apply {
            value.assertLiteral("3")
            assertEquals(DetectorStatus.warning(), status)
        }
        copy.headerFacts.factFor(CustomRomCopyKey.LABEL_NATIVE).apply {
            value.assertLiteral("6")
            assertEquals(DetectorStatus.warning(), status)
        }
        val twoRoms = copyOf(readyReport(detectedRoms = listOf("LineageOS", "crDroid")))
        twoRoms.headerFacts.factFor(CustomRomCopyKey.LABEL_ROMS).value.assertLiteral("LineageOS/crDroid")
    }

    @Test
    fun reducedHeaderFactsPreferFixedScopedUnavailableAndNotApplicableValues() {
        val restricted = copyOf(readyReport(packageVisibility = CustomRomPackageVisibility.RESTRICTED)).headerFacts
        restricted.factFor(CustomRomCopyKey.LABEL_ROMS).apply {
            value.assertMessage(CustomRomCopyKey.VALUE_NONE)
            assertEquals(support, status)
        }
        restricted.factFor(CustomRomCopyKey.LABEL_BUILD).value.assertMessage(CustomRomCopyKey.VALUE_NONE)
        restricted.factFor(CustomRomCopyKey.LABEL_RUNTIME).apply {
            value.assertMessage(CustomRomCopyKey.VALUE_SCOPED)
            assertEquals(support, status)
        }
        restricted.factFor(CustomRomCopyKey.LABEL_NATIVE).apply {
            value.assertMessage(CustomRomCopyKey.VALUE_NONE)
            assertEquals(support, status)
        }
        val unknown = copyOf(
            readyReport(packageVisibility = CustomRomPackageVisibility.UNKNOWN, nativeAvailable = false),
        ).headerFacts
        unknown.factFor(CustomRomCopyKey.LABEL_RUNTIME).value.assertMessage(CustomRomCopyKey.VALUE_UNAVAILABLE)
        unknown.factFor(CustomRomCopyKey.LABEL_RUNTIME).status.let { assertEquals(support, it) }
        unknown.factFor(CustomRomCopyKey.LABEL_NATIVE).apply {
            value.assertMessage(CustomRomCopyKey.VALUE_NA)
            assertEquals(support, status)
        }
        val noPropArea = copyOf(readyReport(propertyAreaAvailable = false, nativeAvailable = false)).headerFacts
        noPropArea.factFor(CustomRomCopyKey.LABEL_BUILD).apply {
            value.assertMessage(CustomRomCopyKey.VALUE_UNAVAILABLE)
            assertEquals(support, status)
        }
        noPropArea.factFor(CustomRomCopyKey.LABEL_RUNTIME).value.assertMessage(CustomRomCopyKey.VALUE_NONE)
        assertEquals(DetectorStatus.allClear(), noPropArea.factFor(CustomRomCopyKey.LABEL_RUNTIME).status)
    }

    @Test
    fun indicatorImpactAlwaysKeepsTheThreeStaticGuidanceBullets() {
        val copy = copyOf(
            readyReport(
                packageVisibility = CustomRomPackageVisibility.RESTRICTED,
                propertyFindings = listOf(CustomRomFinding("ro.build", "rom", "value")),
                nativeAvailable = false,
            ),
        )
        assertEquals(
            listOf(CustomRomCopyKey.TEXT_IMPACT_AFTERMARKET, CustomRomCopyKey.TEXT_IMPACT_ATTESTATION, CustomRomCopyKey.TEXT_IMPACT_NOT_PROOF),
            copy.impactItems.map { it.text.assertMessageKey() },
        )
        assertEquals(
            listOf(DetectorStatus.warning(), DetectorStatus.warning(), support),
            copy.impactItems.map { it.status },
        )
    }

    @Test
    fun cleanImpactExplainsUnavailableReducedOrCleanCoverageThenPackageLimitsAndAbsence() {
        val nativeGap = copyOf(
            readyReport(nativeAvailable = false, packageVisibility = CustomRomPackageVisibility.RESTRICTED),
        )
        assertEquals(
            listOf(
                CustomRomCopyKey.TEXT_IMPACT_NATIVE_UNAVAILABLE,
                CustomRomCopyKey.TEXT_IMPACT_PACKAGE_SCOPED,
                CustomRomCopyKey.TEXT_IMPACT_ABSENCE_NOT_PROOF,
            ),
            nativeGap.impactItems.map { it.text.assertMessageKey() },
        )
        assertTrue(nativeGap.impactItems.all { it.status == support })
        val scoped = copyOf(readyReport(packageVisibility = CustomRomPackageVisibility.UNKNOWN))
        assertEquals(
            listOf(
                CustomRomCopyKey.TEXT_IMPACT_REDUCED_COVERAGE,
                CustomRomCopyKey.TEXT_IMPACT_PACKAGE_UNAVAILABLE,
                CustomRomCopyKey.TEXT_IMPACT_ABSENCE_NOT_PROOF,
            ),
            scoped.impactItems.map { it.text.assertMessageKey() },
        )
        assertTrue(scoped.impactItems.all { it.status == support })
        val serviceGap = copyOf(readyReport(serviceScanAvailable = false))
        assertEquals(
            listOf(CustomRomCopyKey.TEXT_IMPACT_REDUCED_COVERAGE, CustomRomCopyKey.TEXT_IMPACT_ABSENCE_NOT_PROOF),
            serviceGap.impactItems.map { it.text.assertMessageKey() },
        )
        val clean = copyOf(readyReport())
        assertEquals(
            listOf(CustomRomCopyKey.TEXT_IMPACT_NO_COMMON_TRACES, CustomRomCopyKey.TEXT_IMPACT_ABSENCE_NOT_PROOF),
            clean.impactItems.map { it.text.assertMessageKey() },
        )
        assertEquals(DetectorStatus.allClear(), clean.impactItems.first().status)
        assertEquals(support, clean.impactItems.last().status)
    }

    private fun UiText.assertMessageKey(): CustomRomCopyKey =
        (this as? UiText.Message)?.key as? CustomRomCopyKey
            ?: throw AssertionError("Expected a fixed message but was $this")
}
