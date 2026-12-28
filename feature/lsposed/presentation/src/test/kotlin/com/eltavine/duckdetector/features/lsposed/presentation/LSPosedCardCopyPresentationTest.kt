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
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedHeapSample
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedPackageVisibility
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedProbe
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedReport
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignal
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalGroup
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedSignalSeverity
import com.eltavine.duckdetector.features.lsposed.domain.LSPosedStage
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.LSPosedUiCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedLiteral
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedPlural
import com.eltavine.duckdetector.features.lsposed.presentation.copy.lsposedText
import org.junit.Assert.assertEquals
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

    private fun key(text: UiText): LSPosedCopyKey {
        val uiKey = when (text) {
            is UiText.Message -> text.key
            is UiText.Plural -> text.key
            is UiText.Literal -> error("Expected typed copy, got literal ${text.value}")
        }
        return (uiKey as LSPosedUiCopyKey).key
    }

    private fun collectKeys(text: UiText): List<LSPosedCopyKey> = when (text) {
        is UiText.Literal -> emptyList()
        is UiText.Message -> listOf(key(text)) + text.args.flatMap(::collectArgKeys)
        is UiText.Plural -> listOf(key(text)) + text.args.flatMap(::collectArgKeys)
    }

    private fun collectArgKeys(arg: TextArg): List<LSPosedCopyKey> = when (arg) {
        is TextArg.Nested -> collectKeys(arg.text)
        is TextArg.Literal, is TextArg.Count -> emptyList()
    }

    private fun collectPlurals(text: UiText): List<Pair<LSPosedCopyKey, Long>> = when (text) {
        is UiText.Literal -> emptyList()
        is UiText.Message -> text.args.filterIsInstance<TextArg.Nested>()
            .flatMap { collectPlurals(it.text) }
        is UiText.Plural -> listOf(key(text) to text.count) +
            text.args.filterIsInstance<TextArg.Nested>().flatMap { collectPlurals(it.text) }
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
