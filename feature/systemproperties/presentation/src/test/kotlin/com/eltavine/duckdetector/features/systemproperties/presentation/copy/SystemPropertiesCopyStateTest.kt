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

package com.eltavine.duckdetector.features.systemproperties.presentation.copy

import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertyCategory
import com.eltavine.duckdetector.capability.systemproperties.domain.SystemPropertySeverity
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.systemproperties.domain.SystemPropertiesMethodId
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey as Key
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyText as Text
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPropertiesCopyStateTest {
    private val mapper = SystemPropertiesCardCopyMapper()

    @Test
    fun loadingStateUsesCopyKeysAndPlaceholders() {
        val copy = mapper.map(loadingReport())
        assertEquals(Key.TITLE, (copy.title as UiText.Message).key)
        copy.subtitle.asMessage(Key.SUBTITLE_LOADING)
        copy.verdict.asMessage(Key.VERDICT_LOADING)
        copy.summary.asMessage(Key.SUMMARY_LOADING)

        val facts = copy.headerFacts
        assertEquals(4, facts.size)
        assertEquals(
            listOf(Key.FACT_CRITICAL, Key.FACT_REVIEW, Key.FACT_BOOT, Key.FACT_BUILD),
            facts.map { (it.label as UiText.Message).key },
        )
        facts.forEach {
            it.value.asMessage(Key.VALUE_PENDING)
            assertEquals(DetectionSeverity.INFO, it.status.severity)
            assertEquals(InfoKind.SUPPORT, it.status.infoKind)
        }
        assertPlaceholderRows(copy.coreRows, listOf("ro.secure", "ro.debuggable", "service.adb.root", "init.svc.magisk_daemon").map(Text::raw), false)
        assertPlaceholderRows(copy.bootRows, listOf("ro.boot.verifiedbootstate", "ro.boot.flash.locked", "partition.system.verified").map(Text::raw), false)
        assertPlaceholderRows(copy.buildRows, listOf("ro.build.type", "ro.build.tags", "Build.TAGS", "Build.FINGERPRINT").map(Text::raw), false)
        assertPlaceholderRows(copy.sourceRows, listOf("ro.boot.verifiedbootstate", "ro.build.type").map(Text::raw), true)
        assertPlaceholderRows(
            copy.consistencyRows,
            listOf(
                Text.message(Key.PLACEHOLDER_VERIFIED_BOOT_COHERENCE),
                Text.message(Key.PLACEHOLDER_BUILD_TYPE_FINGERPRINT_TAIL),
                Text.message(Key.PLACEHOLDER_PROP_AREA_HOLE, Text.rawArg("u:object_r:shell_prop:s0")),
            ),
            true,
        )
        assertEquals(
            listOf("u:object_r:shell_prop:s0"),
            copy.consistencyRows.last().label.rawArgs(),
        )
        assertPlaceholderRows(copy.infoRows, listOf("ro.product.model", "ro.build.version.security_patch", "ro.build.fingerprint").map(Text::raw), true)

        assertEquals(1, copy.impactItems.size)
        copy.impactItems.single().text.asMessage(Key.IMPACT_LOADING)
        assertEquals(DetectionSeverity.INFO, copy.impactItems.single().status.severity)

        assertEquals(SystemPropertiesMethodId.entries.size, copy.methodRows.size)
        assertEquals(
            listOf(
                Key.METHOD_REFLECTION_API, Key.METHOD_GETPROP_SNAPSHOT, Key.METHOD_JVM_PROPERTY_FALLBACK,
                Key.METHOD_NATIVE_LIBC, Key.METHOD_RAW_BOOT_PARAMS, Key.METHOD_BUILD_CONSTANTS,
                Key.METHOD_SOURCE_CONSISTENCY, Key.METHOD_CROSS_CHECK_RULES, Key.METHOD_PROP_AREA_LAYOUT,
                Key.METHOD_PROPERTY_CATALOG, Key.METHOD_MAPPED_PROPERTY_VALUES,
                Key.METHOD_BUILD_PROPERTY_CONSISTENCY, Key.METHOD_PROPERTY_AREA_MTIMES,
            ),
            copy.methodRows.map { (it.label as UiText.Message).key },
        )
        copy.methodRows.forEach {
            it.value.asMessage(Key.VALUE_PENDING)
            assertEquals(DetectionSeverity.INFO, it.status.severity)
            assertNull(it.detail)
        }
        assertEquals(12, copy.scanRows.size)
        assertEquals(scanLabelKeys(), copy.scanRows.map { (it.label as UiText.Message).key })
        copy.scanRows.forEach {
            it.value.asMessage(Key.VALUE_PENDING)
            assertEquals(DetectionSeverity.INFO, it.status.severity)
        }
        assertSections(copy)
    }

    @Test
    fun failedStateKeepsLocalFailureReasonOnlyAsRawLiteral() {
        val fallbackCopy = mapper.map(failedReport(null))
        fallbackCopy.subtitle.asMessage(Key.SUBTITLE_FAILED)
        fallbackCopy.verdict.asMessage(Key.VERDICT_FAILED)
        fallbackCopy.summary.asMessage(Key.SUMMARY_FAILED_FALLBACK)
        fallbackCopy.impactItems.single().text.asMessage(Key.IMPACT_FAILED_FALLBACK)
        fallbackCopy.impactItems.single().status.let {
            assertEquals(DetectionSeverity.INFO, it.severity)
            assertEquals(InfoKind.ERROR, it.infoKind)
        }
        fallbackCopy.headerFacts.forEach { fact ->
            fact.value.asMessage(Key.VALUE_ERROR)
            assertEquals(InfoKind.ERROR, fact.status.infoKind)
        }
        fallbackCopy.coreRows.forEach {
            it.value.asMessage(Key.VALUE_ERROR)
            assertEquals(InfoKind.ERROR, it.status.infoKind)
        }
        fallbackCopy.methodRows.forEach {
            it.value.asMessage(Key.VALUE_FAILED)
            assertEquals(InfoKind.ERROR, it.status.infoKind)
        }
        fallbackCopy.scanRows.forEach {
            it.value.asMessage(Key.VALUE_ERROR)
            assertEquals(InfoKind.ERROR, it.status.infoKind)
        }

        val rawFailure = "raw scanner error: permission denied"
        val rawCopy = mapper.map(failedReport(rawFailure))
        rawCopy.summary.asLiteral(rawFailure)
        rawCopy.impactItems.single().text.asLiteral(rawFailure)
        assertEquals(InfoKind.ERROR, rawCopy.impactItems.single().status.infoKind)
    }

    @Test
    fun typedFailureKindsUseCatalogCopyWhileMessageAndEmptyValueStayRaw() {
        val noEvidence = mapper.map(noEvidenceReport())
        noEvidence.summary.asMessage(Key.SUMMARY_NO_EVIDENCE)
        noEvidence.impactItems.single().text.asMessage(Key.IMPACT_NO_EVIDENCE)
        assertEquals(InfoKind.ERROR, noEvidence.impactItems.single().status.infoKind)

        val scanFailed = mapper.map(scanFailedReport())
        scanFailed.summary.asMessage(Key.SUMMARY_SCAN_FAILED)
        scanFailed.impactItems.single().text.asMessage(Key.IMPACT_SCAN_FAILED)
        assertEquals(InfoKind.ERROR, scanFailed.impactItems.single().status.infoKind)

        val emptyMessage = mapper.map(failedReport(""))
        emptyMessage.summary.asLiteral("")
        emptyMessage.impactItems.single().text.asLiteral("")

        val lookalike = "No readable system properties, raw boot parameters, or build constants were collected."
        val producerMessage = mapper.map(failedReport(lookalike))
        producerMessage.summary.asLiteral(lookalike)
        producerMessage.impactItems.single().text.asLiteral(lookalike)
    }

    @Test
    fun readyClearStateBuildsSubtitleCountsAndAllClearFacts() {
        val report = readyReport().copy(
            checkedRuleCount = 42,
            infoPropertyCount = 3,
            nativeHitCount = 2,
            buildSignalCount = 1,
        )
        val copy = mapper.map(report)
        copy.subtitle.asMessage(Key.SUBTITLE_READY).let { subtitle ->
            assertEquals(listOf(42L, 3L, 2L, 1L), subtitle.args.map { (it as TextArg.Count).value })
        }
        copy.verdict.asMessage(Key.VERDICT_CLEAR)
        copy.summary.asMessage(Key.SUMMARY_CLEAR)
        assertEquals(
            listOf(Key.VALUE_NONE, Key.VALUE_NONE, Key.VALUE_CLEAN, Key.VALUE_CLEAN),
            copy.headerFacts.map { (it.value as UiText.Message).key },
        )
        copy.headerFacts.take(2).forEach { assertEquals(DetectionSeverity.ALL_CLEAR, it.status.severity) }
        copy.headerFacts.drop(2).forEach {
            assertEquals(DetectionSeverity.INFO, it.status.severity)
            assertEquals(InfoKind.SUPPORT, it.status.infoKind)
        }
        assertTrue(copy.coreRows.isEmpty())
        assertTrue(copy.bootRows.isEmpty())
        assertTrue(copy.buildRows.isEmpty())
        assertTrue(copy.sourceRows.isEmpty())
        assertTrue(copy.consistencyRows.isEmpty())
        assertTrue(copy.infoRows.isEmpty())
        assertTrue(copy.methodRows.isEmpty())
        assertEquals(scanLabelKeys(), copy.scanRows.map { (it.label as UiText.Message).key })
        assertEquals(
            listOf(42L, 0L, 0L, 0L, 0L, 2L, 0L, 0L, 0L, 0L, 0L, 3L),
            copy.scanRows.map { (it.value.asMessage(Key.NUMBER).args.single() as TextArg.Count).value },
        )
        assertEquals(2, copy.impactItems.size)
        copy.impactItems[0].text.asMessage(Key.IMPACT_CLEAR)
        assertEquals(DetectionSeverity.ALL_CLEAR, copy.impactItems[0].status.severity)
        copy.impactItems[1].text.asMessage(Key.IMPACT_CAVEAT)
        assertEquals(DetectionSeverity.INFO, copy.impactItems[1].status.severity)
    }

    @Test
    fun reducedCoverageChangesVerdictSummaryAndImpact() {
        val copy = mapper.map(readyReport().copy(propAreaAvailable = false))
        copy.verdict.asMessage(Key.VERDICT_REDUCED)
        copy.summary.asMessage(Key.SUMMARY_REDUCED)
        assertEquals(2, copy.impactItems.size)
        copy.impactItems[0].text.asMessage(Key.IMPACT_REDUCED)
        assertEquals(DetectionSeverity.INFO, copy.impactItems[0].status.severity)
        copy.impactItems[1].text.asMessage(Key.IMPACT_CAVEAT)
    }

    @Test
    fun warningStateUsesPluralVerdictAndReviewFact() {
        val report = readyReport(
            propertySignals = listOf(
                testSignal(property = "ro.warn", category = SystemPropertyCategory.SECURITY_CORE, severity = SystemPropertySeverity.WARNING),
            ),
        )
        val copy = mapper.map(report)
        copy.verdict.asPlural(Key.VERDICT_WARNING).let {
            assertEquals(1L, it.count)
            assertEquals(1L, (it.args.single() as TextArg.Count).value)
        }
        copy.summary.asMessage(Key.SUMMARY_WARNING)
        val facts = copy.headerFacts
        facts[0].value.asMessage(Key.VALUE_NONE)
        assertEquals(DetectionSeverity.ALL_CLEAR, facts[0].status.severity)
        assertEquals(1L, (facts[1].value.asMessage(Key.NUMBER).args.single() as TextArg.Count).value)
        assertEquals(DetectionSeverity.WARNING, facts[1].status.severity)
        facts[2].value.asMessage(Key.VALUE_CLEAN)
        facts[3].value.asMessage(Key.VALUE_CLEAN)
    }

    @Test
    fun dangerStateBuildsCategoryFactsAndImpactStatuses() {
        val report = readyReport(
            propertySignals = listOf(
                testSignal(property = "boot", category = SystemPropertyCategory.VERIFIED_BOOT, severity = SystemPropertySeverity.DANGER),
                testSignal(property = "build", category = SystemPropertyCategory.BUILD_PROFILE, severity = SystemPropertySeverity.WARNING),
                testSignal(property = "cross", category = SystemPropertyCategory.PROPERTY_CONSISTENCY, severity = SystemPropertySeverity.WARNING),
                testSignal(property = "source", category = SystemPropertyCategory.SOURCE_CONSISTENCY, severity = SystemPropertySeverity.WARNING),
            ),
            propAreaSignals = listOf(
                testSignal(property = "area", category = SystemPropertyCategory.PROPERTY_CONSISTENCY, severity = SystemPropertySeverity.WARNING),
            ),
        ).copy(propAreaHoleCount = 1, checkedRuleCount = 5)
        val copy = mapper.map(report)
        copy.verdict.asPlural(Key.VERDICT_DANGER).let {
            assertEquals(1L, it.count)
            assertEquals(1L, (it.args.single() as TextArg.Count).value)
        }
        copy.summary.asMessage(Key.SUMMARY_DANGER)
        val facts = copy.headerFacts
        assertEquals(1L, (facts[0].value.asMessage(Key.NUMBER).args.single() as TextArg.Count).value)
        assertEquals(DetectionSeverity.DANGER, facts[0].status.severity)
        assertEquals(4L, (facts[1].value.asMessage(Key.NUMBER).args.single() as TextArg.Count).value)
        assertEquals(DetectionSeverity.WARNING, facts[1].status.severity)
        assertEquals(1L, (facts[2].value.asMessage(Key.NUMBER).args.single() as TextArg.Count).value)
        assertEquals(DetectionSeverity.DANGER, facts[2].status.severity)
        assertEquals(1L, (facts[3].value.asMessage(Key.NUMBER).args.single() as TextArg.Count).value)
        assertEquals(DetectionSeverity.WARNING, facts[3].status.severity)

        val inline = copy.subtitle.asMessage(Key.INLINE_SEPARATOR)
        val base = ((inline.args[0] as TextArg.Nested).text as UiText.Message)
        assertEquals(Key.SUBTITLE_READY, base.key)
        assertEquals(5L, (base.args[0] as TextArg.Count).value)
        val holes = ((inline.args[1] as TextArg.Nested).text as UiText.Plural)
        assertEquals(Key.SUBTITLE_HOLES, holes.key)
        assertEquals(1L, holes.count)
        assertEquals(1L, (holes.args.single() as TextArg.Count).value)

        assertEquals(
            listOf(Key.IMPACT_CROSS_CHECK, Key.IMPACT_RAW_HOLE, Key.IMPACT_API_MISMATCH, Key.IMPACT_CAVEAT),
            copy.impactItems.map { (it.text as UiText.Message).key },
        )
        assertEquals(
            listOf(DetectionSeverity.WARNING, DetectionSeverity.WARNING, DetectionSeverity.WARNING, DetectionSeverity.INFO),
            copy.impactItems.map { it.status.severity },
        )
    }

    private fun assertPlaceholderRows(rows: List<SystemPropertiesRowCopy>, labels: List<UiText>, monospace: Boolean) {
        assertEquals(labels, rows.map { it.label })
        rows.forEach {
            it.value.asMessage(Key.VALUE_PENDING)
            assertEquals(DetectionSeverity.INFO, it.status.severity)
            assertEquals(InfoKind.SUPPORT, it.status.infoKind)
            assertEquals(monospace, it.detailMonospace)
            assertNull(it.detail)
        }
    }

    private fun assertSections(copy: SystemPropertiesCardCopy) {
        with(copy.sections) {
            securityRuntime.asMessage(Key.SECTION_SECURITY_RUNTIME)
            verifiedBoot.asMessage(Key.SECTION_VERIFIED_BOOT)
            buildProfile.asMessage(Key.SECTION_BUILD_PROFILE)
            sourceConsistency.asMessage(Key.SECTION_SOURCE_CONSISTENCY)
            crossCheckRules.asMessage(Key.SECTION_CROSS_CHECK_RULES)
            deviceInfo.asMessage(Key.SECTION_DEVICE_INFO)
            impact.asMessage(Key.SECTION_IMPACT)
            detectionMethods.asMessage(Key.SECTION_DETECTION_METHODS)
            scanSummary.asMessage(Key.SECTION_SCAN_SUMMARY)
        }
    }

    private fun scanLabelKeys(): List<Key> = listOf(
        Key.SCAN_RULES_CHECKED, Key.SCAN_RULES_OBSERVED, Key.SCAN_REFLECTION_HITS, Key.SCAN_GETPROP_HITS,
        Key.SCAN_JVM_HITS, Key.SCAN_NATIVE_HITS, Key.SCAN_BOOT_RAW, Key.SCAN_PROP_AREAS_SCANNED,
        Key.SCAN_PROP_AREA_HOLES, Key.SCAN_SOURCE_MISMATCHES, Key.SCAN_CROSS_CHECKS, Key.SCAN_INFO_PROPS,
    )
}
