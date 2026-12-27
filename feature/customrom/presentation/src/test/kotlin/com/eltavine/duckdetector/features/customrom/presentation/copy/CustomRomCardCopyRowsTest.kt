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
import org.junit.Test

class CustomRomCardCopyRowsTest {
    private val support = DetectorStatus.info(InfoKind.SUPPORT)
    private val clear = DetectorStatus.allClear()
    private val warning = DetectorStatus.warning()

    @Test
    fun buildRowsKeepFindingEvidenceLiteralAndFixedDetailMessages() {
        val property = CustomRomFinding(romName = "LineageOS", signal = "ro.lineage.version", detail = "19.1 <raw>")
        val build = CustomRomFinding(romName = "PixelExperience", signal = "ro.build.display", detail = "raw-build 100%")
        val modification = CustomRomModificationFinding(
            category = "prop-area",
            signal = "u:object_r:shell_prop:s0",
            summary = "Abnormal prop area",
            detail = "raw detail",
        )
        val rows = copyOf(
            readyReport(
                propertyFindings = listOf(property),
                buildFindings = listOf(build),
                modificationFindings = listOf(modification),
            ),
        ).buildRows
        assertEquals(3, rows.size)
        assertRawRow(rows[0], property.signal, property.romName, property.detail)
        assertRawRow(rows[1], build.signal, build.romName, build.detail)
        rows[2].label.assertLiteral(modification.signal)
        rows[2].value.assertLiteral(modification.summary)
        val modifiedDetail = rows[2].detail?.single() ?: throw AssertionError("Expected a modification detail")
        modifiedDetail.assertMessage(
            CustomRomCopyKey.DETAIL_METHOD_COLON,
            TextArg.Literal("prop-area"),
            TextArg.Literal("raw detail"),
        )
        assertEquals(true, modifiedDetail !is UiText.Literal)
        assertEquals(warning, rows[2].status)
        assertEquals(true, rows[2].detailMonospace)
    }

    @Test
    fun buildRowsShowCleanAndUnavailableModificationCoverageWithTypedCounts() {
        val typed = copyOf(readyReport(checkedModificationPropertyCount = 18, propertyAreaContextCount = 4)).buildRows
        assertFixedRow(typed[0], CustomRomCopyKey.LABEL_SYSTEM_PROPERTIES, CustomRomCopyKey.VALUE_CLEAN, clear)
        assertFixedRow(typed[1], CustomRomCopyKey.LABEL_BUILD_FIELDS, CustomRomCopyKey.VALUE_CLEAN, clear)
        assertFixedRow(
            typed[2],
            CustomRomCopyKey.LABEL_MODIFICATION,
            CustomRomCopyKey.VALUE_CLEAN,
            clear,
            listOf(message(CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_COUNT_CONTEXTS, TextArg.Count(18), TextArg.Count(4))),
        )
        val bare = copyOf(readyReport(checkedModificationPropertyCount = 0, propertyAreaContextCount = 0)).buildRows
        assertFixedRow(
            bare[2],
            CustomRomCopyKey.LABEL_MODIFICATION,
            CustomRomCopyKey.VALUE_CLEAN,
            clear,
            listOf(message(CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION)),
        )
        val namesOnly = copyOf(readyReport(checkedModificationPropertyCount = 0, propertyAreaContextCount = 4)).buildRows
        assertFixedRow(
            namesOnly[2],
            CustomRomCopyKey.LABEL_MODIFICATION,
            CustomRomCopyKey.VALUE_CLEAN,
            clear,
            listOf(message(CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_NAMES_CONTEXTS, TextArg.Count(4))),
        )
        val countOnly = copyOf(readyReport(checkedModificationPropertyCount = 18, propertyAreaContextCount = 0)).buildRows
        assertFixedRow(
            countOnly[2],
            CustomRomCopyKey.LABEL_MODIFICATION,
            CustomRomCopyKey.VALUE_CLEAN,
            clear,
            listOf(message(CustomRomCopyKey.DETAIL_CLEAN_MODIFICATION_COUNT, TextArg.Count(18))),
        )
        val unavailable = copyOf(readyReport(propertyAreaAvailable = false)).buildRows
        assertFixedRow(
            unavailable[2],
            CustomRomCopyKey.LABEL_MODIFICATION,
            CustomRomCopyKey.VALUE_UNAVAILABLE,
            support,
            listOf(message(CustomRomCopyKey.DETAIL_MODIFICATION_UNAVAILABLE)),
        )
    }

    @Test
    fun runtimeRowsShowCleanScopedUnknownAndUnavailableCoverage() {
        val full = copyOf(readyReport(listedServiceCount = 5)).runtimeRows
        assertFixedRow(full[0], CustomRomCopyKey.LABEL_PACKAGES, CustomRomCopyKey.VALUE_CLEAN, clear)
        assertFixedRow(
            full[1],
            CustomRomCopyKey.LABEL_SERVICES,
            CustomRomCopyKey.VALUE_CLEAN,
            clear,
            listOf(message(CustomRomCopyKey.DETAIL_SERVICES_LISTED, TextArg.Count(5))),
        )
        assertFixedRow(full[2], CustomRomCopyKey.LABEL_REFLECTION, CustomRomCopyKey.VALUE_CLEAN, clear)
        val restricted = copyOf(readyReport(packageVisibility = CustomRomPackageVisibility.RESTRICTED)).runtimeRows
        assertFixedRow(
            restricted[0],
            CustomRomCopyKey.LABEL_PACKAGES,
            CustomRomCopyKey.VALUE_SCOPED,
            support,
            listOf(message(CustomRomCopyKey.DETAIL_PACKAGE_SCOPED)),
        )
        val unknown = copyOf(readyReport(packageVisibility = CustomRomPackageVisibility.UNKNOWN)).runtimeRows
        assertFixedRow(
            unknown[0],
            CustomRomCopyKey.LABEL_PACKAGES,
            CustomRomCopyKey.VALUE_UNAVAILABLE,
            support,
            listOf(message(CustomRomCopyKey.DETAIL_PACKAGE_UNAVAILABLE)),
        )
        val noServices = copyOf(readyReport(serviceScanAvailable = false)).runtimeRows
        assertFixedRow(
            noServices[1],
            CustomRomCopyKey.LABEL_SERVICES,
            CustomRomCopyKey.VALUE_UNAVAILABLE,
            support,
            listOf(message(CustomRomCopyKey.DETAIL_SERVICES_UNAVAILABLE)),
        )
    }

    @Test
    fun runtimeFindingRowsKeepPackageServiceAndReflectionEvidenceLiteral() {
        val pkg = CustomRomFinding(romName = "org.lineageos.settings", signal = "Package present", detail = "org.lineageos.settings")
        val service = CustomRomFinding(romName = "Custom ROM", signal = "ServiceManager.getService", detail = "lineageos.health.HealthService")
        val reflection = CustomRomFinding(romName = "LineageOS", signal = "Reflection constants", detail = "lineage.os.SystemBlacklist")
        val rows = copyOf(
            readyReport(
                packageFindings = listOf(pkg),
                serviceFindings = listOf(service),
                reflectionFindings = listOf(reflection),
            ),
        ).runtimeRows
        assertEquals(3, rows.size)
        assertRawRow(rows[0], pkg.signal, pkg.romName, pkg.detail)
        assertRawRow(rows[1], service.signal, service.romName, service.detail)
        assertRawRow(rows[2], reflection.signal, reflection.romName, reflection.detail)
    }

    @Test
    fun frameworkRowsCoverCleanUnavailableNativeAndUnsupportedSymbols() {
        val clean = copyOf(readyReport()).frameworkRows
        val labels = listOf(
            CustomRomCopyKey.LABEL_RESOURCE_MAPS,
            CustomRomCopyKey.LABEL_PLATFORM_FILES,
            CustomRomCopyKey.LABEL_RECOVERY_SCRIPTS,
            CustomRomCopyKey.LABEL_SELINUX_POLICY,
            CustomRomCopyKey.LABEL_NATIVE_SYMBOLS,
            CustomRomCopyKey.LABEL_PRODUCT_OVERLAYS,
        )
        assertEquals(6, clean.size)
        clean.forEachIndexed { index, row -> assertFixedRow(row, labels[index], CustomRomCopyKey.VALUE_CLEAN, clear) }
        val unavailable = copyOf(readyReport(nativeAvailable = false)).frameworkRows
        assertEquals(6, unavailable.size)
        unavailable.forEachIndexed { index, row ->
            assertFixedRow(
                row,
                labels[index],
                CustomRomCopyKey.VALUE_UNAVAILABLE,
                support,
                listOf(message(CustomRomCopyKey.DETAIL_NATIVE_FRAMEWORK_UNAVAILABLE)),
            )
        }
        val unsupported = copyOf(readyReport(symbolScanAvailable = false)).frameworkRows
        assertFixedRow(
            unsupported[4],
            CustomRomCopyKey.LABEL_NATIVE_SYMBOLS,
            CustomRomCopyKey.VALUE_UNSUPPORTED,
            support,
            listOf(message(CustomRomCopyKey.DETAIL_SYMBOLS_UNSUPPORTED)),
        )
        assertFixedRow(unsupported[0], labels[0], CustomRomCopyKey.VALUE_CLEAN, clear)
        val findingsWin = copyOf(
            readyReport(symbolScanAvailable = false, symbolFindings = listOf(CustomRomFinding("Native symbol trace", "symbol", "offset"))),
        ).frameworkRows
        assertRawRow(findingsWin[4], "symbol", "Native symbol trace", "offset")
    }

    @Test
    fun frameworkFindingRowsKeepRawEvidencePathsAndScriptNames() {
        val resource = CustomRomFinding(romName = "Maps injection", signal = "Resource injection", detail = "/data/res.apk raw")
        val platform = CustomRomFinding(romName = "LineageOS", signal = "Platform file", detail = "/system/etc/permissions/lineage.xml")
        val policy = CustomRomFinding(romName = "Policy trace", signal = "SELinux policy", detail = "allow untrusted_app shell_prop:file read")
        val symbol = CustomRomFinding(romName = "Native symbol trace", signal = "ANetworkSession::threadLoopEv", detail = "offset 0x1234")
        val overlay = CustomRomFinding(romName = "Product overlay", signal = "Overlay trace", detail = "/product/overlay/LineageOverlay.apk")
        val rows = copyOf(
            readyReport(
                resourceInjectionFindings = listOf(resource),
                platformFileFindings = listOf(platform),
                recoveryScripts = listOf("/system/etc/init/hw/init.rom.rc", "/vendor/etc/init/init.foo.rc"),
                policyFindings = listOf(policy),
                symbolFindings = listOf(symbol),
                overlayFindings = listOf(overlay),
            ),
        ).frameworkRows
        assertEquals(7, rows.size)
        assertRawRow(rows[0], resource.signal, resource.romName, resource.detail)
        assertRawRow(rows[1], platform.signal, platform.romName, platform.detail)
        rows[2].label.assertLiteral("init.rom.rc")
        rows[2].value.assertMessage(CustomRomCopyKey.VALUE_CUSTOM_ROM)
        assertEquals(listOf(literal("/system/etc/init/hw/init.rom.rc")), rows[2].detail)
        assertEquals(warning, rows[2].status)
        assertEquals(true, rows[2].detailMonospace)
        rows[3].label.assertLiteral("init.foo.rc")
        rows[3].value.assertMessage(CustomRomCopyKey.VALUE_CUSTOM_ROM)
        assertEquals(listOf(literal("/vendor/etc/init/init.foo.rc")), rows[3].detail)
        assertRawRow(rows[4], policy.signal, policy.romName, policy.detail)
        assertRawRow(rows[5], symbol.signal, symbol.romName, symbol.detail)
        assertRawRow(rows[6], overlay.signal, overlay.romName, overlay.detail)
    }

    @Test
    fun scanRowsShowTypedCountsStatusesAndCoverageGaps() {
        val rows = copyOf(
            readyReport(
                checkedPropertyCount = 10,
                checkedBuildFieldCount = 3,
                checkedModificationPropertyCount = 18,
                propertyAreaContextCount = 4,
                checkedPackageCount = 4,
                checkedServiceCount = 2,
                listedServiceCount = 5,
            ),
        ).scanRows
        val labels = listOf(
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
        assertEquals(11, rows.size)
        rows.forEachIndexed { index, row -> row.label.assertMessage(labels[index]) }
        assertLiteralRow(rows[0], "10", support)
        assertLiteralRow(rows[1], "3", support)
        assertLiteralRow(rows[2], "18", support)
        assertLiteralRow(rows[3], "4", clear)
        assertLiteralRow(rows[4], "0", clear)
        assertLiteralRow(rows[5], "0", clear)
        assertLiteralRow(rows[6], "4", support)
        assertFixedRow(rows[7], CustomRomCopyKey.LABEL_PACKAGE_VISIBILITY, CustomRomCopyKey.VALUE_FULL, clear)
        assertLiteralRow(rows[8], "2", support)
        assertLiteralRow(rows[9], "5", support)
        assertFixedRow(rows[10], CustomRomCopyKey.LABEL_NATIVE_LIBRARY, CustomRomCopyKey.VALUE_LOADED, clear)

        val anomalies = copyOf(
            readyReport(propertyAreaContextCount = 0, propertyAreaAnomalyCount = 2, propertyAreaItemAnomalyCount = 1),
        ).scanRows
        assertLiteralRow(anomalies[3], "0", support)
        assertLiteralRow(anomalies[4], "2", warning)
        assertLiteralRow(anomalies[5], "1", warning)

        val missingArea = copyOf(
            readyReport(propertyAreaAvailable = false, packageVisibility = CustomRomPackageVisibility.RESTRICTED, nativeAvailable = false),
        ).scanRows
        listOf(2, 3, 4, 5).forEach { index ->
            assertFixedRow(
                missingArea[index],
                labels[index],
                CustomRomCopyKey.VALUE_UNAVAILABLE,
                support,
                listOf(message(CustomRomCopyKey.DETAIL_MODIFICATION_UNAVAILABLE)),
            )
        }
        assertFixedRow(missingArea[7], CustomRomCopyKey.LABEL_PACKAGE_VISIBILITY, CustomRomCopyKey.VALUE_SCOPED, support)
        assertFixedRow(missingArea[10], CustomRomCopyKey.LABEL_NATIVE_LIBRARY, CustomRomCopyKey.VALUE_UNAVAILABLE, support)
        val unknown = copyOf(readyReport(packageVisibility = CustomRomPackageVisibility.UNKNOWN)).scanRows
        assertFixedRow(unknown[7], CustomRomCopyKey.LABEL_PACKAGE_VISIBILITY, CustomRomCopyKey.VALUE_UNKNOWN, support)
    }

    private fun assertFixedRow(
        row: CustomRomRowCopy,
        label: CustomRomCopyKey,
        value: CustomRomCopyKey,
        status: DetectorStatus,
        detail: List<UiText>? = null,
    ) {
        row.label.assertMessage(label)
        row.value.assertMessage(value)
        assertEquals(status, row.status)
        assertEquals(detail, row.detail)
    }

    private fun assertLiteralRow(row: CustomRomRowCopy, value: String, status: DetectorStatus) {
        row.value.assertLiteral(value)
        assertEquals(status, row.status)
        assertEquals(null, row.detail)
    }

    private fun assertRawRow(row: CustomRomRowCopy, signal: String, romName: String, detail: String) {
        row.label.assertLiteral(signal)
        row.value.assertLiteral(romName)
        assertEquals(listOf(literal(detail)), row.detail)
        assertEquals(warning, row.status)
        assertEquals(true, row.detailMonospace)
    }
}
