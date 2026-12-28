/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.lsposed.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapEvidence
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyId
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedSignalCopy
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedLiteral as domainLiteral
import com.eltavine.duckdetector.features.lsposed.domain.copy.lsposedText as domainText
import com.eltavine.duckdetector.features.lsposed.presentation.copy.LSPosedUiCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedPlural
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedCardCopyPresentationTest {

    private val mapper = LSPosedCardModelMapper()

    @Test
    fun `loading report gives every visible region typed copy and never raw pending text as a key`() {
        val model = mapper.map(LSPosedReport.loading())
        val copy = requireNotNull(model.copy)

        assertEquals(lsposedText(LSPosedCopyKey.TITLE), copy.title)
        assertEquals(lsposedText(LSPosedCopyKey.SUBTITLE_LOADING), copy.subtitle)
        assertEquals(lsposedText(LSPosedCopyKey.VERDICT_LOADING), copy.verdict)
        assertEquals(lsposedText(LSPosedCopyKey.SUMMARY_LOADING), copy.summary)
        assertEquals(listOf(lsposedText(LSPosedCopyKey.IMPACT_LOADING)), copy.impactItems)
        assertEquals(4, copy.headerFacts.size)
        assertEquals(
            listOf(
                LSPosedCopyKey.FACT_CRITICAL,
                LSPosedCopyKey.FACT_REVIEW,
                LSPosedCopyKey.FACT_BRIDGE,
                LSPosedCopyKey.FACT_PACKAGES,
            ),
            copy.headerFacts.map { key(it.label) },
        )
        assertTrue(copy.headerFacts.all { it.value == lsposedText(LSPosedCopyKey.VALUE_PENDING) })
        assertTrue(copy.scanRows.isNotEmpty())
        assertTrue(copy.scanRows.all { it.value == lsposedText(LSPosedCopyKey.VALUE_PENDING) })
        assertEquals(lsposedText(LSPosedCopyKey.CENSUS_TITLE), copy.classLoader.dialog.title)
        assertEquals(lsposedText(LSPosedCopyKey.CENSUS_SUMMARY), copy.classLoader.dialog.summary)
        assertEquals(lsposedText(LSPosedCopyKey.CENSUS_CLOSE), copy.classLoader.dialog.close)
        assertEquals(lsposedText(LSPosedCopyKey.SCOPE_HINT_LABEL), copy.classLoader.scopeHintLabel)
    }

    @Test
    fun `failed report keeps raw error as literals while fixed chrome stays typed`() {
        val rawError = "Probe failed: /data/adb/lspd/service.dex (errno=13)\\n{\"pid\":42}"
        val model = mapper.map(LSPosedReport.failed(rawError))
        val copy = requireNotNull(model.copy)

        assertEquals(rawError, model.summary)
        assertEquals(UiText.Literal(rawError), copy.summary)
        assertEquals(listOf(UiText.Literal(rawError)), copy.impactItems)
        assertEquals(lsposedText(LSPosedCopyKey.TITLE), copy.title)
        assertEquals(lsposedText(LSPosedCopyKey.SUBTITLE_FAILED), copy.subtitle)
        assertEquals(lsposedText(LSPosedCopyKey.VERDICT_FAILED), copy.verdict)
        assertTrue(copy.scanRows.all { it.value == lsposedText(LSPosedCopyKey.VALUE_ERROR) })
    }

    @Test
    fun `clean report exposes typed verdict impact counts and nested plural subtitle`() {
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            packageVisibility = LSPosedPackageVisibility.FULL,
            earlyHeap = LSPosedHeapSample(
                captured = true,
                available = true,
                scannedRegions = 3,
                coverageKnown = true,
                coverageComplete = true,
            ),
        )
        val model = mapper.map(report)
        val copy = requireNotNull(model.copy)

        assertEquals(lsposedText(LSPosedCopyKey.VERDICT_CLEAN), copy.verdict)
        assertEquals(lsposedText(LSPosedCopyKey.SUMMARY_CLEAN), copy.summary)
        assertEquals(
            listOf(
                lsposedText(LSPosedCopyKey.IMPACT_CLEAN_1),
                lsposedText(LSPosedCopyKey.IMPACT_CLEAN_2),
            ),
            copy.impactItems,
        )
        assertEquals(copy, model.copy)

        val subtitleKeys = collectKeys(copy.subtitle)
        assertTrue(subtitleKeys.contains(LSPosedCopyKey.SUBTITLE_SEPARATOR))
        assertTrue(subtitleKeys.contains(LSPosedCopyKey.SUBTITLE_UNIT_MANAGER))
        assertTrue(subtitleKeys.contains(LSPosedCopyKey.SUBTITLE_UNIT_MODULE))
        assertTrue(subtitleKeys.contains(LSPosedCopyKey.SUBTITLE_UNIT_NATIVE))
        val pluralCounts = collectPlurals(copy.subtitle).associate { it.first to it.second }
        assertEquals(0L, pluralCounts[LSPosedCopyKey.SUBTITLE_UNIT_MANAGER])
        assertEquals(0L, pluralCounts[LSPosedCopyKey.SUBTITLE_UNIT_MODULE])
        assertEquals(0L, pluralCounts[LSPosedCopyKey.SUBTITLE_UNIT_NATIVE])

        assertTrue(
            copy.headerFacts.first().value in setOf(
                lsposedText(LSPosedCopyKey.VALUE_NONE),
                lsposedText(LSPosedCopyKey.VALUE_NA),
            ),
        )
        assertTrue(copy.sectionTitles().all { it is UiText.Message })
        assertTrue(copy.classLoader.metrics.isNotEmpty())
        assertEquals(
            LSPosedCopyKey.METRIC_ART_CLASSLINKER,
            key(copy.classLoader.metrics.first().label),
        )
        assertEquals(LSPosedCopyKey.CENSUS_OPEN_ACTION, key(copy.classLoader.censusOpenAction))
        assertEquals(lsposedLiteral("0"), copy.classLoader.metrics.first().value)
    }

    @Test
    fun `unknown producer signal keeps label value and detail as raw literals`() {
        val rawLabel = "custom_artifact /data/local/tmp/plugin.dex"
        val rawValue = "3 hits (sha256:abc123)"
        val rawDetail = "stack: LSPosedBridge -> org.example.Hook at /proc/self/maps"
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            signals = listOf(
                LSPosedSignal(
                    id = "raw_signal_id",
                    probe = LSPosedProbe.PACKAGE,
                    label = rawLabel,
                    value = rawValue,
                    group = LSPosedSignalGroup.RUNTIME,
                    severity = LSPosedSignalSeverity.WARNING,
                    detail = rawDetail,
                ),
            ),
        )
        val model = mapper.map(report)
        val copy = requireNotNull(model.copy)
        val row = model.runtimeRows.single()
        val rowCopy = requireNotNull(row.copy)

        assertEquals(rawLabel, row.label)
        assertEquals(rawValue, row.value)
        assertEquals(rawDetail, row.detail)
        assertEquals(UiText.Literal(rawLabel), rowCopy.label)
        assertEquals(UiText.Literal(rawValue), rowCopy.value)
        assertEquals(UiText.Literal(rawDetail), rowCopy.detail)
        assertEquals(lsposedPlural(LSPosedCopyKey.VERDICT_WARNING_SIGNALS, 1), copy.verdict)
        assertEquals(UiText.Literal("1"), copy.headerFacts.first { it.fact.name == "REVIEW" }.value)
    }

    @Test
    fun `runtime diagnostic copy ids survive model mapping without becoming literals`() {
        val rawLabel = "legacy raw label"
        val rawValue = "kernel 6.6.30-android15"
        val rawDetail = "raw evidence line"
        val typedValue = domainText(
            LSPosedRuntimeCopyKey.RT_ZYGOTE_DETAIL_COMBINED,
            domainLiteral("first runtime line"),
            domainLiteral("second runtime line"),
        )
        val report = LSPosedReport.loading().copy(
            stage = LSPosedStage.READY,
            signals = listOf(
                LSPosedSignal(
                    id = "rt_zygote",
                    probe = LSPosedProbe.RUNTIME_ARTIFACT,
                    label = rawLabel,
                    value = rawValue,
                    group = LSPosedSignalGroup.RUNTIME,
                    severity = LSPosedSignalSeverity.WARNING,
                    detail = rawDetail,
                    copy = LSPosedSignalCopy(
                        label = domainText(LSPosedRuntimeCopyKey.RT_ZYGOTE_READPROC_UNKNOWN),
                        value = typedValue,
                        detail = domainText(
                            LSPosedRuntimeCopyKey.RT_ZYGOTE_GROUP_UNAVAILABLE,
                        ),
                    ),
                ),
            ),
        )
        val rowCopy = requireNotNull(mapper.map(report).runtimeRows.single().copy)

        assertEquals(LSPosedRuntimeCopyKey.RT_ZYGOTE_READPROC_UNKNOWN, key(rowCopy.label))
        assertEquals(
            UiText.Message(
                LSPosedUiCopyKey(LSPosedRuntimeCopyKey.RT_ZYGOTE_DETAIL_COMBINED),
                listOf(
                    TextArg.Nested(UiText.Literal("first runtime line")),
                    TextArg.Nested(UiText.Literal("second runtime line")),
                ),
            ),
            rowCopy.value,
        )
        assertEquals(
            UiText.Message(
                LSPosedUiCopyKey(LSPosedRuntimeCopyKey.RT_ZYGOTE_GROUP_UNAVAILABLE),
                emptyList(),
            ),
            rowCopy.detail,
        )
        val uiKey = (rowCopy.value as UiText.Message).key as LSPosedUiCopyKey
        assertEquals("lsposed_copy_rt_zygote_detail_combined", uiKey.resourceName)
        assertTrue(rowCopy.label is UiText.Message && rowCopy.value is UiText.Message)
    }

    @Test
    fun `heap sample typed detail localizes status wrappers while evidence fields stay raw`() {
        val sample = LSPosedHeapSample(
            phase = "runtime",
            captured = true,
            available = true,
            hitCount = 2,
            scannedRegions = 4,
            matches = listOf(
                LSPosedHeapEvidence(
                    keyword = "LSPosed",
                    identifier = "org.example.Module",
                    region = "anon:libc_malloc",
                    phase = "startup",
                    sample = "4c 69 62",
                    regionOffset = 4096,
                    startupArgumentLike = true,
                    surroundingToken = "liblspd.so",
                ),
            ),
            mappedBytes = 4096,
            residentBytes = 2048,
            readBytes = 1024,
            budgetExhausted = true,
            coverageKnown = true,
            coverageComplete = false,
        )
        val typed = sample.describeHeapSampleCopy(LSPosedRuntimeCopyKey.RT_HEAP_LABEL_RUNTIME_SCAN)
        val keys = collectKeys(typed)

        assertEquals(LSPosedRuntimeCopyKey.RT_HEAP_SAMPLE_WITH_EVIDENCE, key(typed))
        assertTrue(keys.containsAll(listOf(
            LSPosedRuntimeCopyKey.RT_HEAP_LABEL_RUNTIME_SCAN,
            LSPosedRuntimeCopyKey.RT_HEAP_LABEL_PHASE,
            LSPosedRuntimeCopyKey.RT_HEAP_STATUS_CAPTURED,
            LSPosedRuntimeCopyKey.RT_HEAP_COVERAGE,
            LSPosedRuntimeCopyKey.RT_HEAP_COVERAGE_LIMITED,
            LSPosedRuntimeCopyKey.RT_HEAP_SAMPLE_WITH_EVIDENCE,
        )))
        val evidence = collectLiterals(typed).single { it.startsWith("#1 ") }
        assertTrue(evidence.contains("token=liblspd.so keyword=LSPosed identifier=org.example.Module"))
        assertTrue(evidence.contains("region=anon:libc_malloc offset=4096 phase=startup sample=4c 69 62"))
        assertTrue(evidence.contains("startupArgumentLike=true"))

        val absent = LSPosedHeapSample(phase = "", captured = false)
        val absentCopy = absent.describeHeapSampleCopy(LSPosedRuntimeCopyKey.RT_HEAP_LABEL_EARLY_CAPTURE)
        val absentKeys = collectKeys(absentCopy)
        assertEquals(LSPosedRuntimeCopyKey.RT_HEAP_SAMPLE, key(absentCopy))
        assertTrue(absentKeys.containsAll(listOf(
            LSPosedRuntimeCopyKey.RT_HEAP_LABEL_EARLY_CAPTURE,
            LSPosedRuntimeCopyKey.RT_HEAP_STATUS_NOT_CAPTURED,
            LSPosedRuntimeCopyKey.RT_HEAP_SAMPLE,
        )))
        assertFalse(absentKeys.contains(LSPosedRuntimeCopyKey.RT_HEAP_COVERAGE))
        assertFalse(absentKeys.contains(LSPosedRuntimeCopyKey.RT_HEAP_LABEL_PHASE))
    }

    @Test
    fun `presentation helpers build typed keys with nested arguments and typed counts`() {
        val nested = lsposedText(
            LSPosedCopyKey.SD_CLASSLOADER_TOKEN,
            lsposedLiteral("LSPosedClassLoader@1a2b"),
            lsposedText(LSPosedCopyKey.VALUE_CLEAN),
        )
        val counted = lsposedPlural(LSPosedCopyKey.MS_HIT, 3)
        val row = UiText.Message(
            LSPosedUiCopyKey(LSPosedCopyKey.SD_CLASSLOADER_TOKEN),
            listOf(TextArg.Nested(lsposedLiteral("x")), TextArg.Nested(nested)),
        )

        assertEquals(
            listOf(
                LSPosedCopyKey.SD_CLASSLOADER_TOKEN,
                LSPosedCopyKey.SD_CLASSLOADER_TOKEN,
                LSPosedCopyKey.VALUE_CLEAN,
            ),
            collectKeys(row),
        )
        assertEquals(listOf(LSPosedCopyKey.MS_HIT to 3L), collectPlurals(counted))
        assertTrue(counted is UiText.Plural)
        assertEquals(3L, (counted as UiText.Plural).count)
        assertEquals(TextArg.Count(3L), counted.args.first())
    }

    private fun key(text: UiText): LSPosedCopyId {
        val uiKey = when (text) {
            is UiText.Message -> text.key
            is UiText.Plural -> text.key
            is UiText.Literal -> error("Expected typed copy, got literal ${text.value}")
        }
        return (uiKey as LSPosedUiCopyKey).key
    }

    private fun collectKeys(text: UiText): List<LSPosedCopyId> = when (text) {
        is UiText.Literal -> emptyList()
        is UiText.Message -> listOf(key(text)) + text.args.flatMap(::collectArgKeys)
        is UiText.Plural -> listOf(key(text)) + text.args.flatMap(::collectArgKeys)
    }

    private fun collectArgKeys(arg: TextArg): List<LSPosedCopyId> = when (arg) {
        is TextArg.Nested -> collectKeys(arg.text)
        is TextArg.Literal, is TextArg.Count -> emptyList()
    }

    private fun collectPlurals(text: UiText): List<Pair<LSPosedCopyId, Long>> = when (text) {
        is UiText.Literal -> emptyList()
        is UiText.Message -> text.args.filterIsInstance<TextArg.Nested>()
            .flatMap { collectPlurals(it.text) }
        is UiText.Plural -> listOf(key(text) to text.count) +
            text.args.filterIsInstance<TextArg.Nested>().flatMap { collectPlurals(it.text) }
    }

    private fun collectLiterals(text: UiText): List<String> = when (text) {
        is UiText.Literal -> listOf(text.value)
        is UiText.Message -> text.args.flatMap { arg ->
            when (arg) {
                is TextArg.Literal -> listOf(arg.value)
                is TextArg.Nested -> collectLiterals(arg.text)
                is TextArg.Count -> emptyList()
            }
        }
        is UiText.Plural -> error("Runtime diagnostics are string-only")
    }

    private fun com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedCardCopy.sectionTitles(): List<UiText> =
        listOf(
            sections.classLoaderCensus,
            sections.runtimeChecks,
            sections.binderServices,
            sections.packagesModules,
            sections.seLinuxPolicy,
            sections.nativeTraces,
            sections.impact,
            sections.detectionMethods,
            sections.scanSummary,
        )
}
