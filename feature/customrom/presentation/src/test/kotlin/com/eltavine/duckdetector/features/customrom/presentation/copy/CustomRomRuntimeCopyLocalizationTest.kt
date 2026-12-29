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
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFindingDetail
import com.eltavine.duckdetector.features.customrom.domain.CustomRomLabel
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodOutcome
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodResult
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodSummary
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationCopy
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationDetail
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.CustomRomStage
import com.eltavine.duckdetector.features.customrom.domain.PropAreaHoleRange
import com.eltavine.duckdetector.features.customrom.domain.ResourceMapDevice
import org.junit.Assert.assertEquals
import org.junit.Test

/** Locks the typed copy wiring for runtime diagnostics that previously fell back to English prose. */
class CustomRomRuntimeCopyLocalizationTest {

    @Test
    fun `failed fallback guidance uses typed copy while raw exception text stays literal`() {
        val fallback = copyOf(
            readyReport(
                stage = CustomRomStage.FAILED,
                errorMessage = "Custom ROM scan failed.",
                errorMessageIsFallback = true,
            ),
        )
        fallback.summary.assertMessage(CustomRomCopyKey.SUMMARY_FAILED)
        fallback.impactItems.single().text.assertMessage(CustomRomCopyKey.TEXT_IMPACT_FAILED_FALLBACK)

        val missing = copyOf(readyReport(stage = CustomRomStage.FAILED))
        missing.summary.assertMessage(CustomRomCopyKey.SUMMARY_FAILED)
        missing.impactItems.single().text.assertMessage(CustomRomCopyKey.TEXT_IMPACT_FAILED_FALLBACK)

        val raw = copyOf(
            readyReport(stage = CustomRomStage.FAILED, errorMessage = "raw failure <x>"),
        )
        raw.summary.assertLiteral("raw failure <x>")
        raw.impactItems.single().text.assertLiteral("raw failure <x>")
    }

    @Test
    fun `synthetic labels translate in facts verdict and finding values`() {
        val labels = mapOf(
            "Modified System" to CustomRomLabel.MODIFIED_SYSTEM,
            "Other Custom ROM" to CustomRomLabel.OTHER_CUSTOM_ROM,
            "Native symbol trace" to CustomRomLabel.NATIVE_SYMBOL_TRACE,
        )
        val copy = copyOf(
            readyReport(
                detectedRoms = listOf("Modified System", "Other Custom ROM", "Native symbol trace"),
                detectedRomLabels = labels,
            ),
        )

        assertEquals(
            "VALUE_ROM_OVERFLOW[VALUE_ROM_JOINED[VALUE_MODIFIED_SYSTEM[],VALUE_OTHER_CUSTOM_ROM[]],#1]",
            copy.headerFacts.first(factKey(CustomRomCopyKey.LABEL_ROMS)).value.sketch(),
        )
        assertEquals(
            "VERDICT_DETECTED[VERDICT_ROM_MULTIPLE[#3]]",
            copy.verdict.sketch(),
        )

        val single = copyOf(
            readyReport(
                detectedRoms = listOf("Modified System"),
                detectedRomLabels = labels,
            ),
        )
        assertEquals(
            "VERDICT_DETECTED[VERDICT_ROM_SINGLE[VALUE_MODIFIED_SYSTEM[]]]",
            single.verdict.sketch(),
        )
        assertEquals("VALUE_MODIFIED_SYSTEM[]", single.headerFacts.first(factKey(CustomRomCopyKey.LABEL_ROMS)).value.sketch())

        val brands = copyOf(readyReport(detectedRoms = listOf("LineageOS", "PixelExperience")))
        assertEquals("\"LineageOS/PixelExperience\"", brands.headerFacts.first(factKey(CustomRomCopyKey.LABEL_ROMS)).value.sketch())
    }

    @Test
    fun `raw and synthetic finding rows keep evidence separate from translated labels`() {
        val copy = copyOf(
            readyReport(
                packageFindings = listOf(
                    CustomRomFinding(
                        romName = "Other Custom ROM",
                        signal = "com.example.package",
                        detail = "com.example.package",
                        romLabel = CustomRomLabel.OTHER_CUSTOM_ROM,
                    ),
                    CustomRomFinding(
                        romName = "Some Brand",
                        signal = "com.brand.package",
                        detail = "com.brand.package",
                    ),
                ),
                symbolFindings = listOf(
                    CustomRomFinding(
                        romName = "Native symbol trace",
                        signal = "ANetworkSession::threadLoopEv",
                        detail = "/apex/com.android.media/lib64/libstagefright.so",
                        romLabel = CustomRomLabel.NATIVE_SYMBOL_TRACE,
                    ),
                ),
            ),
        )

        val typedPackage = copy.runtimeRows.single { it.label.sketch() == "\"com.example.package\"" }
        assertEquals("VALUE_OTHER_CUSTOM_ROM[]", typedPackage.value.sketch())
        assertEquals(listOf("\"com.example.package\""), typedPackage.detail!!.map { it.sketch() })

        val rawPackage = copy.runtimeRows.single { it.label.sketch() == "\"com.brand.package\"" }
        assertEquals("\"Some Brand\"", rawPackage.value.sketch())
        assertEquals(listOf("\"com.brand.package\""), rawPackage.detail!!.map { it.sketch() })

        val symbolRow = copy.frameworkRows.single { it.label.sketch() == "\"ANetworkSession::threadLoopEv\"" }
        assertEquals("VALUE_NATIVE_SYMBOL_TRACE[]", symbolRow.value.sketch())
        assertEquals(
            listOf("\"/apex/com.android.media/lib64/libstagefright.so\""),
            symbolRow.detail!!.map { it.sketch() },
        )
    }

    @Test
    fun `typed modification findings translate categories summaries and explanations`() {
        val copy = copyOf(richReport())
        val bootloader = copy.buildRows.single { it.label.sketch() == "\"ro.boot.flash.locked\"" }
        assertEquals("MODIFICATION_SUMMARY_BOOTLOADER[]", bootloader.value.sketch())
        assertEquals(
            "DETAIL_METHOD_COLON[MODIFICATION_CATEGORY_BOOTLOADER[],\"ro.boot.flash.locked=0\"]",
            bootloader.detail!!.single().sketch(),
        )

        val area = copy.buildRows.single { it.label.sketch() == "\"system\"" }
        assertEquals("MODIFICATION_SUMMARY_PROP_AREA[]", area.value.sketch())
        val holes = "DETAIL_MODIFICATION_PROP_AREA_HOLES[\"system\",PLURAL_FINDING_HOLES@4[#4]," +
            "DETAIL_MODIFICATION_PROP_AREA_HOLES_MORE[DETAIL_FINDING_RANGE_JOIN[" +
            "DETAIL_FINDING_RANGE_JOIN[\"@0x10+64\",\"@0x20+128\"],\"@0x30+256\"]]]"
        assertEquals(
            "DETAIL_METHOD_COLON[MODIFICATION_CATEGORY_PROP_AREA[],$holes]",
            area.detail!!.single().sketch(),
        )

        val serial = copy.buildRows.single { it.label.sketch() == "\"ro.serialno\"" }
        assertEquals("MODIFICATION_SUMMARY_PROP_SERIAL[]", serial.value.sketch())
        assertEquals(
            "DETAIL_METHOD_COLON[MODIFICATION_CATEGORY_PROP_SERIAL[],\"serial=abc\"]",
            serial.detail!!.single().sketch(),
        )

        val tail = copy.buildRows.single { it.label.sketch() == "\"vendor\"" }
        assertEquals("MODIFICATION_SUMMARY_PROP_TAIL[]", tail.value.sketch())
        assertEquals(
            "DETAIL_METHOD_COLON[MODIFICATION_CATEGORY_PROP_TAIL[],DETAIL_MODIFICATION_PROP_TAIL[\"vendor\"]]",
            tail.detail!!.single().sketch(),
        )
    }

    @Test
    fun `typed framework details and method ranges share the same copy`() {
        val copy = copyOf(richReport())
        val mapLines = listOf(
            "DETAIL_FINDING_RESOURCE_MAP_DEVICES[PLURAL_FINDING_RESOURCE_MAP_DEVICES@2[#2]]",
            "DETAIL_FINDING_RESOURCE_MAP_DEVICE[\"00:01\",PLURAL_FINDING_RESOURCE_MAP_MAPPINGS@3[#3]]",
            "DETAIL_FINDING_RESOURCE_MAP_DEVICE[\"00:02\",PLURAL_FINDING_RESOURCE_MAP_MAPPINGS@1[#1]]",
        )
        val mapRow = copy.frameworkRows.single { it.label.sketch() == "\"framework-res.apk\"" }
        assertEquals("VALUE_MODIFIED_SYSTEM[]", mapRow.value.sketch())
        assertEquals(mapLines, mapRow.detail!!.map { it.sketch() })

        val policyLine = "DETAIL_FINDING_POLICY_HITS[\"/vendor/etc/selinux/vendor_sepolicy.cil\"," +
            "PLURAL_FINDING_POLICY_HITS@3[#3]]"
        val policyRow = copy.frameworkRows.single { it.label.sketch() == "\"hal_lineage\"" }
        assertEquals("\"LineageOS\"", policyRow.value.sketch())
        assertEquals(listOf(policyLine), policyRow.detail!!.map { it.sketch() })

        val mapMethod = copy.methodRows.single { row -> row.label.sketch() == "LABEL_METHOD_MAPS_INJECTION[]" }
        assertEquals(
            listOf("DETAIL_METHOD_COLON[\"framework-res.apk\",${mapLines.first()}]") + mapLines.drop(1),
            mapMethod.detail!!.map { it.sketch() },
        )
        val policyMethod = copy.methodRows.single { row -> row.label.sketch() == "LABEL_METHOD_NATIVE_POLICY[]" }
        assertEquals(
            listOf("DETAIL_METHOD_COLON[\"LineageOS\",$policyLine]"),
            policyMethod.detail!!.map { it.sketch() },
        )

        val modificationMethod = copy.methodRows.single { row -> row.label.sketch() == "LABEL_METHOD_MODIFICATION_SCAN[]" }
        val lines = modificationMethod.detail!!.map { it.sketch() }
        assertEquals(4, lines.size)
        assertEquals(
            "DETAIL_METHOD_MODIFICATION_FINDING[MODIFICATION_CATEGORY_BOOTLOADER[],\"ro.boot.flash.locked\"," +
                "MODIFICATION_SUMMARY_BOOTLOADER[],\"ro.boot.flash.locked=0\"]",
            lines[0],
        )
    }

    @Test
    fun `unclassified findings keep canonical category summary and raw detail`() {
        val rawModification = CustomRomModificationFinding(
            category = "Prop area",
            signal = "raw:signal",
            summary = "Abnormal prop area",
            detail = "mode=644 uid=0 gid=0",
        )
        val rawMap = CustomRomFinding(
            romName = "Modified System",
            signal = "framework-res.apk",
            detail = "03-11 10:00:00 device id=00:01 mappings=2",
            romLabel = CustomRomLabel.MODIFIED_SYSTEM,
        )
        val rawPolicy = CustomRomFinding(
            romName = "Unknown Brand",
            signal = "hal_unknown",
            detail = "/vendor/etc/selinux/vendor_sepolicy.cil (2 hits)",
        )
        val copy = copyOf(
            readyReport(
                modificationFindings = listOf(rawModification),
                resourceInjectionFindings = listOf(rawMap),
                policyFindings = listOf(rawPolicy),
                methods = listOf(
                    CustomRomMethodResult(
                        label = "Modification probe",
                        summary = "1 signals",
                        outcome = CustomRomMethodOutcome.DETECTED,
                        kind = CustomRomMethodKind.MODIFICATION_SCAN,
                        summaryCopy = CustomRomMethodSummary.SignalCount(1),
                    ),
                    CustomRomMethodResult(
                        label = "Maps",
                        summary = "1 traces",
                        outcome = CustomRomMethodOutcome.DETECTED,
                        kind = CustomRomMethodKind.MAPS_INJECTION,
                        summaryCopy = CustomRomMethodSummary.TraceCount(1),
                    ),
                ),
            ),
        )

        val row = copy.buildRows.single { it.label.sketch() == "\"raw:signal\"" }
        assertEquals("\"Abnormal prop area\"", row.value.sketch())
        assertEquals(
            listOf("DETAIL_METHOD_COLON[\"Prop area\",\"mode=644 uid=0 gid=0\"]"),
            row.detail!!.map { it.sketch() },
        )
        val modificationMethod = copy.methodRows.single { it.label.sketch() == "LABEL_METHOD_MODIFICATION_SCAN[]" }
        assertEquals(
            listOf("DETAIL_METHOD_MODIFICATION_FINDING[\"Prop area\",\"raw:signal\",\"Abnormal prop area\",\"mode=644 uid=0 gid=0\"]"),
            modificationMethod.detail!!.map { it.sketch() },
        )

        val mapRow = copy.frameworkRows.single { it.label.sketch() == "\"framework-res.apk\"" }
        assertEquals("VALUE_MODIFIED_SYSTEM[]", mapRow.value.sketch())
        assertEquals(
            listOf("\"03-11 10:00:00 device id=00:01 mappings=2\""),
            mapRow.detail!!.map { it.sketch() },
        )
        val mapsMethod = copy.methodRows.single { it.label.sketch() == "LABEL_METHOD_MAPS_INJECTION[]" }
        assertEquals(
            listOf("DETAIL_METHOD_COLON[\"framework-res.apk\",\"03-11 10:00:00 device id=00:01 mappings=2\"]"),
            mapsMethod.detail!!.map { it.sketch() },
        )

        val policyRow = copy.frameworkRows.single { it.label.sketch() == "\"hal_unknown\"" }
        assertEquals("\"Unknown Brand\"", policyRow.value.sketch())
        assertEquals(
            listOf("\"/vendor/etc/selinux/vendor_sepolicy.cil (2 hits)\""),
            policyRow.detail!!.map { it.sketch() },
        )
    }

    private fun richReport(): CustomRomReport = readyReport(
        detectedRoms = listOf("Modified System"),
        detectedRomLabels = mapOf("Modified System" to CustomRomLabel.MODIFIED_SYSTEM),
        modificationFindings = listOf(
            CustomRomModificationFinding(
                category = "Bootloader",
                signal = "ro.boot.flash.locked",
                summary = "Unlocked bootloader",
                detail = "ro.boot.flash.locked=0",
                copy = CustomRomModificationCopy(CustomRomModificationKind.BOOTLOADER),
            ),
            CustomRomModificationFinding(
                category = "Prop area",
                signal = "system",
                summary = "Abnormal prop area",
                detail = "holes=4",
                copy = CustomRomModificationCopy(
                    CustomRomModificationKind.PROP_AREA,
                    CustomRomModificationDetail.PropAreaHoles(
                        context = "system",
                        holeCount = 4,
                        ranges = listOf(
                            PropAreaHoleRange("10", 64),
                            PropAreaHoleRange("20", 128),
                            PropAreaHoleRange("30", 256),
                        ),
                    ),
                ),
            ),
            CustomRomModificationFinding(
                category = "Prop serial",
                signal = "ro.serialno",
                summary = "Abnormal prop serial",
                detail = "serial=abc",
                copy = CustomRomModificationCopy(CustomRomModificationKind.PROP_SERIAL),
            ),
            CustomRomModificationFinding(
                category = "Prop tail",
                signal = "vendor",
                summary = "Residual prop value",
                detail = "tail bytes",
                copy = CustomRomModificationCopy(
                    CustomRomModificationKind.PROP_TAIL,
                    CustomRomModificationDetail.ResidualPropTail("vendor"),
                ),
            ),
        ),
        resourceInjectionFindings = listOf(
            CustomRomFinding(
                romName = "Modified System",
                signal = "framework-res.apk",
                detail = "canonical map detail",
                romLabel = CustomRomLabel.MODIFIED_SYSTEM,
                detailCopy = CustomRomFindingDetail.ResourceMapInjection(
                    deviceCount = 2,
                    devices = listOf(
                        ResourceMapDevice("00:01", 3),
                        ResourceMapDevice("00:02", 1),
                    ),
                ),
            ),
        ),
        policyFindings = listOf(
            CustomRomFinding(
                romName = "LineageOS",
                signal = "hal_lineage",
                detail = "/vendor/etc/selinux/vendor_sepolicy.cil (3 hits)",
                detailCopy = CustomRomFindingDetail.PolicyHits("/vendor/etc/selinux/vendor_sepolicy.cil", 3),
            ),
        ),
        methods = listOf(
            method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.SignalCount(4)),
            method(CustomRomMethodKind.MAPS_INJECTION, CustomRomMethodSummary.TraceCount(2)),
            method(CustomRomMethodKind.NATIVE_POLICY, CustomRomMethodSummary.HitCount(3)),
        ),
    )

    private fun method(kind: CustomRomMethodKind, summary: CustomRomMethodSummary) = CustomRomMethodResult(
        label = "canonical",
        summary = "canonical",
        outcome = CustomRomMethodOutcome.DETECTED,
        kind = kind,
        summaryCopy = summary,
    )

    private fun factKey(key: CustomRomCopyKey): (CustomRomFactCopy) -> Boolean =
        { fact -> (fact.label as? UiText.Message)?.key == key }

    private fun UiText.sketch(): String = when (this) {
        is UiText.Literal -> "\"$value\""
        is UiText.Message -> "$key[${args.joinToString(",") { it.sketch() }}]"
        is UiText.Plural -> "$key@$count[${args.joinToString(",") { it.sketch() }}]"
    }

    private fun TextArg.sketch(): String = when (this) {
        is TextArg.Literal -> "\"$value\""
        is TextArg.Count -> "#$value"
        is TextArg.Nested -> text.sketch()
    }
}
