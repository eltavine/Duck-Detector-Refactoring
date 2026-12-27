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
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.CustomRomStage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CustomRomCardCopyStateTest {
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val error = DetectorStatus.info(InfoKind.ERROR)
    private val romLabels = listOf(
        CustomRomCopyKey.LABEL_ROMS,
        CustomRomCopyKey.LABEL_BUILD,
        CustomRomCopyKey.LABEL_RUNTIME,
        CustomRomCopyKey.LABEL_NATIVE,
    )
    private val buildLabels = listOf(
        CustomRomCopyKey.LABEL_SYSTEM_PROPERTIES,
        CustomRomCopyKey.LABEL_BUILD_FIELDS,
    )
    private val runtimeLabels = listOf(
        CustomRomCopyKey.LABEL_PACKAGES,
        CustomRomCopyKey.LABEL_SERVICES,
        CustomRomCopyKey.LABEL_REFLECTION,
    )
    private val frameworkLabels = listOf(
        CustomRomCopyKey.LABEL_RESOURCE_MAPS,
        CustomRomCopyKey.LABEL_PLATFORM_FILES,
        CustomRomCopyKey.LABEL_RECOVERY_SCRIPTS,
        CustomRomCopyKey.LABEL_SELINUX_POLICY,
        CustomRomCopyKey.LABEL_NATIVE_SYMBOLS,
        CustomRomCopyKey.LABEL_PRODUCT_OVERLAYS,
    )
    private val methodLabels = listOf(
        CustomRomCopyKey.LABEL_METHOD_PROPERTY_SCAN,
        CustomRomCopyKey.LABEL_METHOD_BUILD_FIELD_SCAN,
        CustomRomCopyKey.LABEL_METHOD_MODIFICATION_SCAN,
        CustomRomCopyKey.LABEL_METHOD_PACKAGE_SCAN,
        CustomRomCopyKey.LABEL_METHOD_SERVICE_SCAN,
        CustomRomCopyKey.LABEL_METHOD_REFLECTION_SCAN,
        CustomRomCopyKey.LABEL_METHOD_MAPS_INJECTION,
        CustomRomCopyKey.LABEL_METHOD_NATIVE_FILES,
        CustomRomCopyKey.LABEL_METHOD_NATIVE_POLICY,
        CustomRomCopyKey.LABEL_METHOD_NATIVE_SYMBOLS,
        CustomRomCopyKey.LABEL_METHOD_NATIVE_LIBRARY,
    )
    private val scanLabels = listOf(
        CustomRomCopyKey.LABEL_PROPERTIES_CHECKED,
        CustomRomCopyKey.LABEL_BUILD_FIELDS_CHECKED,
        CustomRomCopyKey.LABEL_MODIFICATION_PROPS_CHECKED,
        CustomRomCopyKey.LABEL_PROP_AREA_CONTEXTS,
        CustomRomCopyKey.LABEL_PROP_AREA_ANOMALIES,
        CustomRomCopyKey.LABEL_PROP_ITEM_ANOMALIES,
        CustomRomCopyKey.LABEL_PACKAGES_CHECKED,
        CustomRomCopyKey.LABEL_PACKAGE_VISIBILITY,
        CustomRomCopyKey.LABEL_NAMED_SERVICES_CHECKED,
        CustomRomCopyKey.LABEL_SERVICES_LISTED,
        CustomRomCopyKey.LABEL_NATIVE_LIBRARY,
    )

    @Test
    fun loadingPlaceholdersUseFixedMessagesAndTypedPendingValues() {
        val copy = copyOf(CustomRomReport.loading())
        copy.title.assertMessage(CustomRomCopyKey.TITLE)
        copy.subtitle.assertMessage(CustomRomCopyKey.SUBTITLE_LOADING)
        copy.verdict.assertMessage(CustomRomCopyKey.VERDICT_LOADING)
        copy.summary.assertMessage(CustomRomCopyKey.SUMMARY_LOADING)
        assertFacts(copy, romLabels, CustomRomCopyKey.VALUE_PENDING, support)
        assertRows(copy.buildRows, buildLabels, CustomRomCopyKey.VALUE_PENDING, support)
        assertRows(copy.runtimeRows, runtimeLabels, CustomRomCopyKey.VALUE_PENDING, support)
        assertRows(copy.frameworkRows, frameworkLabels, CustomRomCopyKey.VALUE_PENDING, support)
        assertRows(copy.methodRows, methodLabels, CustomRomCopyKey.VALUE_PENDING, support)
        assertRows(copy.scanRows, scanLabels, CustomRomCopyKey.VALUE_PENDING, support)
        val impact = copy.impactItems.single()
        impact.text.assertMessage(CustomRomCopyKey.TEXT_IMPACT_GATHERING)
        assertEquals(support, impact.status)
        assertSections(copy)
    }

    @Test
    fun failedStateKeepsRawErrorMessageLiteralInSummaryAndImpact() {
        val rawError = "NativeTest 810: u:object_r:shell_prop:s0 at /data/property <bad>"
        val copy = copyOf(readyReport(stage = CustomRomStage.FAILED, errorMessage = rawError))
        copy.title.assertMessage(CustomRomCopyKey.TITLE)
        copy.subtitle.assertMessage(CustomRomCopyKey.SUBTITLE_FAILED)
        copy.verdict.assertMessage(CustomRomCopyKey.VERDICT_FAILED)
        copy.summary.assertLiteral(rawError)
        assertFacts(copy, romLabels, CustomRomCopyKey.VALUE_ERROR, error)
        assertRows(copy.buildRows, buildLabels, CustomRomCopyKey.VALUE_ERROR, error)
        assertRows(copy.runtimeRows, runtimeLabels, CustomRomCopyKey.VALUE_ERROR, error)
        assertRows(copy.frameworkRows, frameworkLabels, CustomRomCopyKey.VALUE_ERROR, error)
        assertRows(copy.methodRows, methodLabels, CustomRomCopyKey.VALUE_ERROR, error)
        assertRows(copy.scanRows, scanLabels, CustomRomCopyKey.VALUE_ERROR, error)
        val impact = copy.impactItems.single()
        impact.text.assertLiteral(rawError)
        assertEquals(error, impact.status)
        assertSections(copy)
    }

    @Test
    fun failedStateWithoutMessageFallsBackToFixedCopy() {
        val copy = copyOf(readyReport(stage = CustomRomStage.FAILED))
        copy.summary.assertMessage(CustomRomCopyKey.SUMMARY_FAILED)
        val impact = copy.impactItems.single()
        impact.text.assertMessage(CustomRomCopyKey.TEXT_IMPACT_FAILED_FALLBACK)
        assertEquals(error, impact.status)
    }

    @Test
    fun readySubtitleCarriesTypedCountsWithAndWithoutModificationCoverage() {
        val full = copyOf(
            readyReport(
                checkedPropertyCount = 11,
                checkedModificationPropertyCount = 18,
                checkedPackageCount = 4,
                checkedServiceCount = 2,
            ),
        )
        full.subtitle.assertMessage(
            CustomRomCopyKey.SUBTITLE_READY_FULL,
            TextArg.Count(11),
            TextArg.Count(18),
            TextArg.Count(4),
            TextArg.Count(2),
        )
        val noMods = copyOf(
            readyReport(
                propertyAreaAvailable = false,
                checkedPropertyCount = 11,
                checkedModificationPropertyCount = 18,
                checkedPackageCount = 4,
                checkedServiceCount = 2,
            ),
        )
        noMods.subtitle.assertMessage(
            CustomRomCopyKey.SUBTITLE_READY_NO_MOD,
            TextArg.Count(11),
            TextArg.Count(4),
            TextArg.Count(2),
        )
    }

    @Test
    fun readyVerdictJoinsTypedRomModificationAndSymbolPartsInOrder() {
        val copy = copyOf(
            readyReport(
                detectedRoms = listOf("LineageOS", "PixelExperience", "crDroid"),
                modificationFindings = listOf(CustomRomModificationFinding("c", "s", "sum", "d")),
                symbolFindings = listOf(
                    CustomRomFinding("native", "sig", "trace one"),
                    CustomRomFinding("native", "sig", "trace two"),
                ),
            ),
        )
        val verdict = copy.verdict.assertKey(CustomRomCopyKey.VERDICT_DETECTED)
        val joined = verdict.args.single().asNestedText().assertKey(CustomRomCopyKey.VERDICT_JOINED)
        val romAndMods = joined.args[0].asNestedText().assertKey(CustomRomCopyKey.VERDICT_JOINED)
        val symbols = joined.args[1].asNestedText()
        symbols.assertPlural(CustomRomCopyKey.PLURAL_VERDICT_SYMBOL_TRACES, 2)
        val roms = romAndMods.args[0].asNestedText().assertMessage(
            CustomRomCopyKey.VERDICT_ROM_MULTIPLE,
            TextArg.Count(3),
        )
        assertTrue(roms.args.single() is TextArg.Count)
        val mods = romAndMods.args[1].asNestedText()
        mods.assertPlural(CustomRomCopyKey.PLURAL_VERDICT_MODIFICATIONS, 1)
    }

    @Test
    fun singleRomSignatureUsesRawLiteralArgument() {
        val rom = "Lineage<s>%1\$s' 19.1"
        val copy = copyOf(
            readyReport(
                detectedRoms = listOf(rom),
                modificationFindings = listOf(CustomRomModificationFinding("c", "s", "sum", "d")),
            ),
        )
        val verdict = copy.verdict.assertKey(CustomRomCopyKey.VERDICT_DETECTED)
        val joined = verdict.args.single().asNestedText().assertKey(CustomRomCopyKey.VERDICT_JOINED)
        val romPart = joined.args[0].asNestedText().assertMessage(
            CustomRomCopyKey.VERDICT_ROM_SINGLE,
            TextArg.Literal(rom),
        )
        assertEquals(rom, (romPart.args.single() as TextArg.Literal).value)
        joined.args[1].asNestedText().assertPlural(CustomRomCopyKey.PLURAL_VERDICT_MODIFICATIONS, 1)
    }

    @Test
    fun cleanVerdictDistinguishesReducedCoverageFromNoSignatures() {
        copyOf(readyReport()).verdict.assertMessage(CustomRomCopyKey.VERDICT_NO_SIGNATURES)
        copyOf(readyReport(packageVisibility = CustomRomPackageVisibility.RESTRICTED))
            .verdict.assertMessage(CustomRomCopyKey.VERDICT_REDUCED)
        copyOf(readyReport(nativeAvailable = false)).verdict.assertMessage(CustomRomCopyKey.VERDICT_REDUCED)
        copyOf(readyReport(symbolScanAvailable = false)).verdict.assertMessage(CustomRomCopyKey.VERDICT_REDUCED)
        copyOf(readyReport(serviceScanAvailable = false)).verdict.assertMessage(CustomRomCopyKey.VERDICT_REDUCED)
        copyOf(readyReport(propertyAreaAvailable = false)).verdict.assertMessage(CustomRomCopyKey.VERDICT_REDUCED)
        copyOf(readyReport(propertyAreaParseFailures = 2)).verdict.assertMessage(CustomRomCopyKey.VERDICT_REDUCED)
    }

    @Test
    fun detectedVerdictWinsOverReducedCoverageAndSummaryRespectsNativePrecedence() {
        val reducedWithIndicator = copyOf(
            readyReport(
                packageVisibility = CustomRomPackageVisibility.UNKNOWN,
                propertyFindings = listOf(CustomRomFinding("ro.build", "rom", "value")),
            ),
        )
        reducedWithIndicator.verdict.assertMessage(CustomRomCopyKey.VERDICT_REDUCED)
        reducedWithIndicator.summary.assertMessage(CustomRomCopyKey.SUMMARY_DETECTED)
        copyOf(readyReport(nativeAvailable = false)).summary
            .assertMessage(CustomRomCopyKey.SUMMARY_NATIVE_UNAVAILABLE)
        copyOf(readyReport(symbolScanAvailable = false)).summary
            .assertMessage(CustomRomCopyKey.SUMMARY_REDUCED_COVERAGE)
        copyOf(readyReport()).summary.assertMessage(CustomRomCopyKey.SUMMARY_CLEAN)
    }


    private fun TextArg.asNestedText(): UiText = (this as? TextArg.Nested)?.text
        ?: throw AssertionError("Expected nested text but was $this")

    private fun UiText.assertKey(key: CustomRomCopyKey): UiText.Message {
        val message = this as? UiText.Message ?: throw AssertionError("Expected message $key but was $this")
        assertEquals(key, message.key)
        return message
    }

    private fun UiText.assertMessageKey(): CustomRomCopyKey =
        (this as? UiText.Message)?.key as? CustomRomCopyKey
            ?: throw AssertionError("Expected a fixed message but was $this")

    private fun assertFacts(
        copy: CustomRomCardCopy,
        labels: List<CustomRomCopyKey>,
        value: CustomRomCopyKey,
        status: DetectorStatus,
    ) {
        assertEquals(labels, copy.headerFacts.map { it.label.assertMessageKey() })
        copy.headerFacts.forEachIndexed { index, fact ->
            fact.label.assertMessage(labels[index])
            fact.value.assertMessage(value)
            assertEquals(status, fact.status)
        }
    }

    private fun assertRows(
        rows: List<CustomRomRowCopy>,
        labels: List<CustomRomCopyKey>,
        value: CustomRomCopyKey,
        status: DetectorStatus,
    ) {
        assertEquals(labels.size, rows.size)
        rows.forEachIndexed { index, row ->
            row.label.assertMessage(labels[index])
            row.value.assertMessage(value)
            assertEquals(status, row.status)
            assertEquals(null, row.detail)
        }
    }

    private fun assertSections(copy: CustomRomCardCopy) {
        copy.sections.buildSignals.assertMessage(CustomRomCopyKey.SECTION_BUILD_SIGNALS)
        copy.sections.runtimeSignals.assertMessage(CustomRomCopyKey.SECTION_RUNTIME_SIGNALS)
        copy.sections.frameworkTraces.assertMessage(CustomRomCopyKey.SECTION_FRAMEWORK_TRACES)
        copy.sections.impact.assertMessage(CustomRomCopyKey.SECTION_IMPACT)
        copy.sections.methods.assertMessage(CustomRomCopyKey.SECTION_METHODS)
        copy.sections.scanSummary.assertMessage(CustomRomCopyKey.SECTION_SCAN_SUMMARY)
    }
}
