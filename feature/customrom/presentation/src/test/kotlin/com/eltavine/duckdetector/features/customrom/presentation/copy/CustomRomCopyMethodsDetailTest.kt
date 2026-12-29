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

import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodOutcome
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodResult
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodSummary
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import org.junit.Assert.assertEquals
import org.junit.Test

class CustomRomCopyMethodsDetailTest {
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val clear = DetectorStatus.allClear()
    private val warning = DetectorStatus.warning()

    private fun finding(signal: String, detail: String = "raw value-$signal") =
        CustomRomFinding(romName = "LineageOS", signal = signal, detail = detail)

    private fun method(
        kind: CustomRomMethodKind,
        copy: CustomRomMethodSummary,
        outcome: CustomRomMethodOutcome = CustomRomMethodOutcome.CLEAN,
    ) = CustomRomMethodResult(label = "label", summary = "canonical", outcome = outcome, kind = kind, summaryCopy = copy)

    private fun rowOf(report: CustomRomReport) = copyOf(report).methodRows

    @Test
    fun propertyAndBuildScanDetailsPairRawSignalWithRawValue() {
        val report = readyReport(
            propertyFindings = listOf(finding("ro.lineage.version", "19.1-<raw>")),
            buildFindings = listOf(finding("ro.build.display", "100% raw")),
            methods = listOf(
                method(CustomRomMethodKind.PROPERTY_SCAN, CustomRomMethodSummary.HitCount(1), CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.BUILD_FIELD_SCAN, CustomRomMethodSummary.HitCount(1), CustomRomMethodOutcome.DETECTED),
            ),
        )
        val rows = rowOf(report)
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_FIELD_EQUALS, raw("ro.lineage.version"), raw("19.1-<raw>"))),
            rows[0].detail,
        )
        rows[0].value.assertPlural(CustomRomCopyKey.PLURAL_METHOD_HITS, 1)
        assertEquals(warning, rows[0].status)
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_FIELD_EQUALS, raw("ro.build.display"), raw("100% raw"))),
            rows[1].detail,
        )
        assertEquals(warning, rows[1].status)
        assertEquals(true, rows[1].detailMonospace)
    }

    @Test
    fun cleanPropertyScanHasNoDetail() {
        val report = readyReport(methods = listOf(method(CustomRomMethodKind.PROPERTY_SCAN, CustomRomMethodSummary.Clean)))
        val row = rowOf(report).single()
        assertEquals(null, row.detail)
        row.value.assertMessage(CustomRomCopyKey.VALUE_CLEAN)
        assertEquals(clear, row.status)
    }

    @Test
    fun modificationFindingsAppendUnvalidatedAreasAndOverlapContexts() {
        val report = readyReport(
            modificationFindings = listOf(
                CustomRomModificationFinding(category = "prop-area", signal = "ro.test.sig", summary = "synthetic summary", detail = "raw-detail"),
            ),
            propertyAreaParseFailures = 2,
            propertyAreaOverlapContexts = listOf("context-a", "context-b"),
            methods = listOf(
                method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.SignalCount(1), CustomRomMethodOutcome.DETECTED),
            ),
        )
        val row = rowOf(report).single()
        row.value.assertPlural(CustomRomCopyKey.PLURAL_METHOD_SIGNALS, 1)
        assertEquals(warning, row.status)
        assertEquals(
            listOf<UiText>(
                message(CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_FINDING, raw("prop-area"), raw("ro.test.sig"), raw("synthetic summary"), raw("raw-detail")),
                message(CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_UNVALIDATED, count(2)),
                message(CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_OVERLAP, raw("context-a, context-b")),
            ),
            row.detail,
        )
    }

    @Test
    fun modificationCoverageErrorWithoutFindingsKeepsRawContexts() {
        val report = readyReport(
            propertyAreaParseFailures = 2,
            propertyAreaOverlapContexts = listOf("ctx-810"),
            methods = listOf(
                method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.LayoutError, CustomRomMethodOutcome.SUPPORT),
            ),
        )
        val row = rowOf(report).single()
        row.value.assertMessage(CustomRomCopyKey.VALUE_LAYOUT_ERROR)
        assertEquals(support, row.status)
        assertEquals(
            listOf<UiText>(
                message(CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_COVERAGE_ERROR, count(2)),
                message(CustomRomCopyKey.DETAIL_METHOD_MODIFICATION_OVERLAP, raw("ctx-810")),
            ),
            row.detail,
        )
    }

    @Test
    fun cleanModificationDetailCountsOnlyPositiveTrackedParameters() {
        val both = readyReport(
            propertyAreaAvailable = true,
            checkedModificationPropertyCount = 18,
            propertyAreaContextCount = 4,
            methods = listOf(method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.Clean)),
        )
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_COUNT_CONTEXTS, count(18), count(4))),
            rowOf(both).single().detail,
        )
        val none = readyReport(
            propertyAreaAvailable = true,
            checkedModificationPropertyCount = 0,
            propertyAreaContextCount = 0,
            methods = listOf(method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.Clean)),
        )
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION)),
            rowOf(none).single().detail,
        )
        val names = readyReport(
            propertyAreaAvailable = true,
            checkedModificationPropertyCount = 3,
            propertyAreaContextCount = 0,
            methods = listOf(method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.Clean)),
        )
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_COUNT, count(3))),
            rowOf(names).single().detail,
        )
        val contexts = readyReport(
            propertyAreaAvailable = true,
            checkedModificationPropertyCount = 0,
            propertyAreaContextCount = 2,
            methods = listOf(method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.Clean)),
        )
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_NAMES_CONTEXTS, count(2))),
            rowOf(contexts).single().detail,
        )
    }

    @Test
    fun modificationUnavailableKeepsFixedUnavailableDetail() {
        val report = readyReport(
            propertyAreaAvailable = false,
            methods = listOf(
                method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.Unavailable, CustomRomMethodOutcome.SUPPORT),
            ),
        )
        val row = rowOf(report).single()
        row.value.assertMessage(CustomRomCopyKey.VALUE_UNAVAILABLE)
        assertEquals(listOf<UiText>(message(CustomRomCopyKey.DETAIL_MODIFICATION_UNAVAILABLE)), row.detail)
        assertEquals(support, row.status)
    }

    @Test
    fun packageDetailsCoverScopedUnavailableAndFindingBranches() {
        val scoped = readyReport(
            packageVisibility = CustomRomPackageVisibility.RESTRICTED,
            methods = listOf(method(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.Scoped)),
        )
        val scopedRow = rowOf(scoped).single()
        assertEquals(listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_PACKAGE_SCOPED)), scopedRow.detail)
        scopedRow.value.assertMessage(CustomRomCopyKey.VALUE_SCOPED)
        val unknown = readyReport(
            packageVisibility = CustomRomPackageVisibility.UNKNOWN,
            methods = listOf(method(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.Unavailable)),
        )
        assertEquals(listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_PACKAGE_UNKNOWN)), rowOf(unknown).single().detail)
        val found = readyReport(
            packageFindings = listOf(finding("com.example.rom")),
            methods = listOf(method(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.PackageCount(1))),
        )
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw("com.example.rom"), raw("raw value-com.example.rom"))),
            rowOf(found).single().detail,
        )
        val clean = readyReport(methods = listOf(method(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.Clean)))
        assertEquals(null, rowOf(clean).single().detail)
    }

    @Test
    fun serviceDetailAlwaysCarriesListedCountPrefixBeforeRawFindings() {
        val clean = readyReport(
            listedServiceCount = 7,
            serviceScanAvailable = true,
            methods = listOf(method(CustomRomMethodKind.SERVICE_SCAN, CustomRomMethodSummary.Clean)),
        )
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_SERVICES_LISTED, count(7))),
            rowOf(clean).single().detail,
        )
        val found = readyReport(
            serviceFindings = listOf(finding("com.example.service")),
            listedServiceCount = 12,
            serviceScanAvailable = true,
            methods = listOf(method(CustomRomMethodKind.SERVICE_SCAN, CustomRomMethodSummary.ServiceCount(1))),
        )
        assertEquals(
            listOf<UiText>(
                message(CustomRomCopyKey.DETAIL_METHOD_SERVICES_LISTED, count(12)),
                message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw("com.example.service"), raw("raw value-com.example.service")),
            ),
            rowOf(found).single().detail,
        )
        val unavailable = readyReport(
            listedServiceCount = 0,
            serviceScanAvailable = false,
            methods = listOf(method(CustomRomMethodKind.SERVICE_SCAN, CustomRomMethodSummary.Unavailable)),
        )
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_SERVICES_UNAVAILABLE)),
            rowOf(unavailable).single().detail,
        )
    }

    @Test
    fun reflectionMapsAndPolicyDetailsUseTheirRawEvidenceSlots() {
        val report = readyReport(
            reflectionFindings = listOf(finding("hiddenField", "raw reflection value")),
            resourceInjectionFindings = listOf(finding("sig-maps", "raw maps trace")),
            policyFindings = listOf(CustomRomFinding(romName = "SELinux policy", signal = "policy.sig", detail = "raw policy line")),
            methods = listOf(
                method(CustomRomMethodKind.REFLECTION_SCAN, CustomRomMethodSummary.ConstantsFound),
                method(CustomRomMethodKind.MAPS_INJECTION, CustomRomMethodSummary.TraceCount(1)),
                method(CustomRomMethodKind.NATIVE_POLICY, CustomRomMethodSummary.HitCount(1)),
            ),
        )
        val rows = rowOf(report)
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_FIELD_EQUALS, raw("hiddenField"), raw("raw reflection value"))),
            rows[0].detail,
        )
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw("sig-maps"), raw("raw maps trace"))),
            rows[1].detail,
        )
        rows[1].value.assertPlural(CustomRomCopyKey.PLURAL_METHOD_TRACES, 1)
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw("SELinux policy"), raw("raw policy line"))),
            rows[2].detail,
        )
        rows[2].value.assertPlural(CustomRomCopyKey.PLURAL_METHOD_HITS, 1)
    }

    @Test
    fun nativeFilesDetailJoinsPlatformFilesScriptsAndOverlaysRaw() {
        val report = readyReport(
            platformFileFindings = listOf(CustomRomFinding(romName = "pr", signal = "pf", detail = "raw platform detail")),
            recoveryScripts = listOf("/system/etc/init/hw/init.rom.rc"),
            overlayFindings = listOf(CustomRomFinding(romName = "or", signal = "of", detail = "raw overlay detail")),
            methods = listOf(method(CustomRomMethodKind.NATIVE_FILES, CustomRomMethodSummary.TraceCount(3))),
        )
        val row = rowOf(report).single()
        row.value.assertPlural(CustomRomCopyKey.PLURAL_METHOD_TRACES, 3)
        assertEquals(
            listOf<UiText>(
                message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw("pr"), raw("raw platform detail")),
                message(CustomRomCopyKey.DETAIL_METHOD_SCRIPT, raw("/system/etc/init/hw/init.rom.rc")),
                message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw("or"), raw("raw overlay detail")),
            ),
            row.detail,
        )
        val empty = readyReport(methods = listOf(method(CustomRomMethodKind.NATIVE_FILES, CustomRomMethodSummary.Clean)))
        assertEquals(null, rowOf(empty).single().detail)
    }

    @Test
    fun nativeSymbolDetailsFollowAvailabilityAndSupportBranches() {
        val found = readyReport(
            symbolFindings = listOf(CustomRomFinding(romName = "Native symbol trace", signal = "sig-symbol", detail = "raw symbol trace")),
            methods = listOf(method(CustomRomMethodKind.NATIVE_SYMBOLS, CustomRomMethodSummary.TraceCount(1))),
        )
        assertEquals(
            listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_COLON, raw("sig-symbol"), raw("raw symbol trace"))),
            rowOf(found).single().detail,
        )
        val noNative = readyReport(
            nativeAvailable = false,
            methods = listOf(
                method(CustomRomMethodKind.NATIVE_SYMBOLS, CustomRomMethodSummary.Unavailable, CustomRomMethodOutcome.SUPPORT),
            ),
        )
        val noNativeRow = rowOf(noNative).single()
        noNativeRow.value.assertMessage(CustomRomCopyKey.VALUE_UNAVAILABLE)
        assertEquals(support, noNativeRow.status)
        assertEquals(listOf<UiText>(message(CustomRomCopyKey.DETAIL_METHOD_NATIVE_FRAMEWORK_UNAVAILABLE)), noNativeRow.detail)
        val noSymbols = readyReport(
            symbolScanAvailable = false,
            methods = listOf(
                method(CustomRomMethodKind.NATIVE_SYMBOLS, CustomRomMethodSummary.Unsupported, CustomRomMethodOutcome.SUPPORT),
            ),
        )
        val noSymbolsRow = rowOf(noSymbols).single()
        noSymbolsRow.value.assertMessage(CustomRomCopyKey.VALUE_UNSUPPORTED)
        assertEquals(support, noSymbolsRow.status)
        assertEquals(listOf<UiText>(message(CustomRomCopyKey.DETAIL_SYMBOLS_UNSUPPORTED)), noSymbolsRow.detail)
        val clean = readyReport(methods = listOf(method(CustomRomMethodKind.NATIVE_SYMBOLS, CustomRomMethodSummary.Clean)))
        val cleanRow = rowOf(clean).single()
        assertEquals(null, cleanRow.detail)
        assertEquals(clear, cleanRow.status)
    }

    @Test
    fun nativeLibraryRowHasNoDetailAndIsAlwaysAvailable() {
        val loaded = readyReport(methods = listOf(method(CustomRomMethodKind.NATIVE_LIBRARY, CustomRomMethodSummary.Loaded)))
        val loadedRow = rowOf(loaded).single()
        loadedRow.value.assertMessage(CustomRomCopyKey.VALUE_LOADED)
        assertEquals(clear, loadedRow.status)
        assertEquals(null, loadedRow.detail)
        val unavailable = readyReport(
            methods = listOf(
                method(CustomRomMethodKind.NATIVE_LIBRARY, CustomRomMethodSummary.Unavailable, CustomRomMethodOutcome.SUPPORT),
            ),
        )
        val unavailableRow = rowOf(unavailable).single()
        unavailableRow.value.assertMessage(CustomRomCopyKey.VALUE_UNAVAILABLE)
        assertEquals(support, unavailableRow.status)
        assertEquals(null, unavailableRow.detail)
    }
}
