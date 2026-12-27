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

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.customrom.domain.CustomRomFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodKind
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodOutcome
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodResult
import com.eltavine.duckdetector.features.customrom.domain.CustomRomMethodSummary
import com.eltavine.duckdetector.features.customrom.domain.CustomRomModificationFinding
import com.eltavine.duckdetector.features.customrom.domain.CustomRomPackageVisibility
import com.eltavine.duckdetector.features.customrom.domain.CustomRomReport
import com.eltavine.duckdetector.features.customrom.domain.CustomRomStage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Proves every [CustomRomCopyKey] is reachable through the real card mapper. */
class CustomRomCopyReachabilityTest {

    private val modification = CustomRomModificationFinding(
        category = "prop-area",
        signal = "u:object_r:shell_prop:s0",
        summary = "Abnormal prop area",
        detail = "raw detail",
    )

    private fun finding(signal: String, detail: String = "raw value of $signal") =
        CustomRomFinding(romName = "LineageOS", signal = signal, detail = detail)

    private fun method(
        kind: CustomRomMethodKind,
        summary: CustomRomMethodSummary,
        outcome: CustomRomMethodOutcome = CustomRomMethodOutcome.CLEAN,
    ) = CustomRomMethodResult(label = "canonical", summary = "canonical", outcome = outcome, kind = kind, summaryCopy = summary)

    @Test
    fun everyKeyIsReachableFromSomeMappedState() {
        val used = mutableSetOf<CopyKey>()
        states().forEach { report -> Collector(used).collect(copyOf(report)) }
        val missing = CustomRomCopyKey.entries.toSet() - used
        assertTrue("Unreachable custom ROM copy keys: $missing", missing.isEmpty())
        val unexpected = used - CustomRomCopyKey.entries.toSet()
        assertTrue("Unexpected foreign copy keys: $unexpected", unexpected.isEmpty())
        assertEquals(CustomRomCopyKey.entries.size, used.size)
    }

    @Test
    fun everyKeyIsBoundOnceAndMapperUsesOnlyPluralKeysForPluralText() {
        val used = mutableSetOf<CopyKey>()
        val collector = Collector(used)
        states().forEach { report -> collector.collect(copyOf(report)) }
        assertTrue(collector.pluralKeys.all { key -> key.name.startsWith("PLURAL_") })
        assertTrue(CustomRomCopyKey.entries.filter { it.name.startsWith("PLURAL_") }.all { it in collector.pluralKeys })
    }

    private fun states(): List<CustomRomReport> = listOf(
        // Loading and failed placeholders, including the fixed failed fallbacks.
        readyReport(stage = CustomRomStage.LOADING),
        readyReport(stage = CustomRomStage.FAILED),
        readyReport(stage = CustomRomStage.FAILED, errorMessage = "raw failure <x>"),
        // Clean full coverage.
        readyReport(),
        // Clean modification detail variants.
        readyReport(checkedModificationPropertyCount = 18, propertyAreaContextCount = 4, methods = listOf(method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.Clean))),
        readyReport(checkedModificationPropertyCount = 0, propertyAreaContextCount = 4),
        readyReport(checkedModificationPropertyCount = 0, propertyAreaContextCount = 0),
        // Detected verdict variants and header overflow.
        readyReport(detectedRoms = listOf("LineageOS")),
        readyReport(detectedRoms = listOf("LineageOS", "PixelExperience")),
        readyReport(detectedRoms = listOf("LineageOS", "PixelExperience", "crDroid")),
        readyReport(
            detectedRoms = listOf("LineageOS", "PixelExperience"),
            modificationFindings = listOf(modification),
            symbolFindings = listOf(finding("symbol")),
        ),
        readyReport(propertyFindings = listOf(finding("ro.lineage.version"))),
        // Every typed method kind and summary, with every finding family present.
        readyReport(
            propertyFindings = listOf(finding("ro.prop")),
            buildFindings = listOf(finding("ro.build")),
            packageFindings = listOf(finding("package")),
            serviceFindings = listOf(finding("service")),
            reflectionFindings = listOf(finding("reflection")),
            resourceInjectionFindings = listOf(finding("maps")),
            platformFileFindings = listOf(finding("platform")),
            recoveryScripts = listOf("/system/etc/init/hw/init.rom.rc"),
            policyFindings = listOf(finding("policy")),
            overlayFindings = listOf(finding("overlay")),
            symbolFindings = listOf(finding("symbol")),
            checkedModificationPropertyCount = 18,
            propertyAreaContextCount = 4,
            methods = listOf(
                method(CustomRomMethodKind.PROPERTY_SCAN, CustomRomMethodSummary.HitCount(1), CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.BUILD_FIELD_SCAN, CustomRomMethodSummary.HitCount(2), CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.SignalCount(1), CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.PackageCount(1), CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.SERVICE_SCAN, CustomRomMethodSummary.ServiceCount(1), CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.REFLECTION_SCAN, CustomRomMethodSummary.ConstantsFound, CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.MAPS_INJECTION, CustomRomMethodSummary.TraceCount(1), CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.NATIVE_FILES, CustomRomMethodSummary.TraceCount(3), CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.NATIVE_POLICY, CustomRomMethodSummary.HitCount(1), CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.NATIVE_SYMBOLS, CustomRomMethodSummary.TraceCount(1), CustomRomMethodOutcome.DETECTED),
                method(CustomRomMethodKind.NATIVE_LIBRARY, CustomRomMethodSummary.Loaded),
            ),
        ),
        // Modification findings with parse failures and overlap contexts.
        readyReport(
            modificationFindings = listOf(modification),
            propertyAreaParseFailures = 2,
            propertyAreaOverlapContexts = listOf("ctx-a"),
            methods = listOf(method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.SignalCount(1), CustomRomMethodOutcome.DETECTED)),
        ),
        // Modification coverage error without findings.
        readyReport(
            propertyAreaParseFailures = 2,
            propertyAreaOverlapContexts = listOf("ctx-810"),
            methods = listOf(
                method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.LayoutError, CustomRomMethodOutcome.SUPPORT),
                method(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.Scoped, CustomRomMethodOutcome.SUPPORT),
                method(CustomRomMethodKind.NATIVE_SYMBOLS, CustomRomMethodSummary.Unsupported, CustomRomMethodOutcome.SUPPORT),
            ),
        ),
        // Partial modification coverage with unavailable property area.
        readyReport(
            propertyAreaAvailable = false,
            methods = listOf(method(CustomRomMethodKind.MODIFICATION_SCAN, CustomRomMethodSummary.PartialCoverage, CustomRomMethodOutcome.SUPPORT)),
        ),
        // Native framework unavailable.
        readyReport(
            nativeAvailable = false,
            methods = listOf(
                method(CustomRomMethodKind.NATIVE_SYMBOLS, CustomRomMethodSummary.Unavailable, CustomRomMethodOutcome.SUPPORT),
                method(CustomRomMethodKind.NATIVE_LIBRARY, CustomRomMethodSummary.Unavailable, CustomRomMethodOutcome.SUPPORT),
            ),
        ),
        // Symbol scan unsupported on this platform.
        readyReport(
            symbolScanAvailable = false,
            methods = listOf(method(CustomRomMethodKind.NATIVE_SYMBOLS, CustomRomMethodSummary.Unsupported, CustomRomMethodOutcome.SUPPORT)),
        ),
        // Service inventory unavailable.
        readyReport(
            serviceScanAvailable = false,
            methods = listOf(method(CustomRomMethodKind.SERVICE_SCAN, CustomRomMethodSummary.Unavailable, CustomRomMethodOutcome.SUPPORT)),
        ),
        // Scoped and unknown package visibility.
        readyReport(
            packageVisibility = CustomRomPackageVisibility.RESTRICTED,
            methods = listOf(method(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.Scoped, CustomRomMethodOutcome.SUPPORT)),
        ),
        readyReport(
            packageVisibility = CustomRomPackageVisibility.UNKNOWN,
            methods = listOf(method(CustomRomMethodKind.PACKAGE_SCAN, CustomRomMethodSummary.Unavailable, CustomRomMethodOutcome.SUPPORT)),
        ),
    )

    private class Collector(private val keys: MutableSet<CopyKey> = mutableSetOf()) {
        val pluralKeys = mutableSetOf<CustomRomCopyKey>()

        fun collect(copy: CustomRomCardCopy) {
            add(copy.title)
            add(copy.subtitle)
            add(copy.verdict)
            add(copy.summary)
            copy.headerFacts.forEach { fact ->
                add(fact.label)
                add(fact.value)
            }
            (copy.buildRows + copy.runtimeRows + copy.frameworkRows + copy.methodRows + copy.scanRows).forEach { row ->
                add(row.label)
                add(row.value)
                row.detail?.forEach(::add)
            }
            copy.impactItems.forEach { item -> add(item.text) }
            with(copy.sections) {
                listOf(buildSignals, runtimeSignals, frameworkTraces, impact, methods, scanSummary).forEach(::add)
            }
        }

        private fun add(text: UiText) {
            when (text) {
                is UiText.Literal -> Unit
                is UiText.Message -> {
                    keys += text.key
                    text.args.forEach(::addArg)
                }
                is UiText.Plural -> {
                    keys += text.key
                    (text.key as? CustomRomCopyKey)?.let(pluralKeys::add)
                    text.args.forEach(::addArg)
                }
            }
        }

        private fun addArg(arg: TextArg) {
            when (arg) {
                is TextArg.Literal, is TextArg.Count -> Unit
                is TextArg.Nested -> add(arg.text)
            }
        }
    }
}
