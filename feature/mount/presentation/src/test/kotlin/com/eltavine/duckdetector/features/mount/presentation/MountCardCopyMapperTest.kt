/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */
package com.eltavine.duckdetector.features.mount.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.mount.domain.*
import com.eltavine.duckdetector.features.mount.presentation.copy.MountCopyKey as Key
import com.eltavine.duckdetector.features.mount.presentation.model.MountHeaderFact
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MountCardCopyMapperTest {
    private val mapper = MountCardCopyMapper()

    @Test
    fun `loading card is entirely typed copy`() {
        val copy = mapper.map(report(MountStage.LOADING))
        assertEquals(UiText.Message(Key.TITLE), copy.title)
        assertEquals(UiText.Message(Key.SUBTITLE_LOADING), copy.subtitle)
        assertEquals(UiText.Message(Key.VERDICT_LOADING), copy.verdict)
        assertEquals(UiText.Message(Key.SUMMARY_LOADING), copy.summary)
        assertTrue(copy.impactsOnlyTyped())
    }

    @Test
    fun `failed card keeps producer error verbatim`() {
        val raw = "open /proc/self/mountinfo: EACCES (raw detail)"
        val copy = mapper.map(report(MountStage.FAILED, error = raw))
        assertEquals(UiText.Literal(raw), copy.summary)
        assertEquals(UiText.Literal(raw), copy.impactItems.single().text)
        assertEquals(UiText.Message(Key.VERDICT_FAILED_DEFAULT), copy.verdict)
        assertEquals(UiText.Message(Key.SUBTITLE_FAILED), copy.subtitle)
    }

    @Test
    fun `finding labels use typed kinds while evidence and path details stay literal`() {
        val rawValue = "/data/adb/magisk/raw/path"
        val finding = MountFinding("raw.id", "Raw producer label", rawValue, MountFindingGroup.ARTIFACTS,
            MountFindingSeverity.DANGER, detail = "inode=4242 mode=0755", detailMonospace = true,
            kind = MountFindingKind.MAGISK_DATA_DIRECTORY)
        val renaming = MountFinding("statx.id", "Raw statx label", "st_dev 1", MountFindingGroup.CONSISTENCY,
            MountFindingSeverity.WARNING, kind = MountFindingKind.STATX_MOUNT_ID_DIFFERS, copyArgs = listOf("raw"))
        val copy = mapper.map(report(MountStage.READY, findings = listOf(finding, renaming)))
        val artifact = copy.artifactRows.single()
        assertEquals(UiText.Message(Key.FINDING_MAGISK_DATA_DIRECTORY), artifact.label)
        assertEquals(UiText.Literal(rawValue), artifact.value)
        assertEquals(UiText.Literal("inode=4242 mode=0755"), artifact.detail)
        assertTrue(artifact.detailMonospace)
        val consistency = copy.consistencyRows.single()
        assertEquals(UiText.Message(Key.FINDING_STATX_MOUNT_ID_DIFFERS), consistency.label)
        assertEquals(UiText.Literal("st_dev 1"), consistency.value)
    }

    @Test
    fun `legacy findings and impacts without typed kinds keep raw text`() {
        val finding = MountFinding("legacy.id", "legacy label", "legacy value", MountFindingGroup.RUNTIME,
            MountFindingSeverity.INFO)
        val impactText = "legacy impact sentence"
        val copy = mapper.map(report(MountStage.READY, findings = listOf(finding),
            impacts = listOf(MountImpact(impactText, MountFindingSeverity.WARNING))))
        assertEquals(UiText.Literal("legacy label"), copy.runtimeRows.single().label)
        assertEquals(UiText.Literal("legacy value"), copy.runtimeRows.single().value)
        assertEquals(UiText.Literal(impactText), copy.impactItems.single().text)
    }

    @Test
    fun `typed impact templates carry only literal count and ignore producer prose`() {
        val impact = MountImpact("wrong raw prose", MountFindingSeverity.INFO, MountImpactKind.PERMISSION_BOUNDARIES)
        val copy = mapper.map(report(MountStage.READY, impacts = listOf(impact), denied = 2))
        val item = copy.impactItems.single()
        assertEquals(UiText.Message(Key.IMPACT_PERMISSION_BOUNDARIES, listOf(TextArg.Literal("2"))), item.text)
        assertEquals(UiText.Plural(Key.COUNT, 2, listOf(TextArg.Count(2))),
            copy.scanRows.first { it.label == UiText.Message(Key.HEADER_PERMISSION_DENIED) }.value)
    }

    @Test
    fun `typed method summary and fixed detail use keys while raw detail stays literal`() {
        val fixed = MountMethodResult("raw label", "3 raw hits", MountMethodOutcome.WARNING,
            detail = "untrusted raw detail", kind = MountMethodKind.PATH_PROBES,
            summaryKind = MountMethodSummaryKind.HITS, summaryCount = 3,
            detailKind = MountMethodDetailKind.FIXED, copyArgs = listOf("/proc/raw path"))
        val raw = MountMethodResult("legacy raw label", "legacy raw summary", MountMethodOutcome.CLEAN,
            detail = "/sys raw line", kind = MountMethodKind.SHELL_TMP,
            detailKind = MountMethodDetailKind.RAW)
        val copy = mapper.map(report(MountStage.READY, methods = listOf(fixed, raw)))
        val first = copy.methodRows[0]
        assertEquals(UiText.Message(Key.METHOD_PATH_PROBES), first.label)
        assertEquals(UiText.Plural(Key.COUNT_HITS, 3, listOf(TextArg.Count(3))), first.value)
        assertEquals(UiText.Message(Key.METHOD_DETAIL_PATH, listOf(TextArg.Literal("/proc/raw path"))), first.detail)
        assertTrue(first.detailMonospace)
        val second = copy.methodRows[1]
        assertEquals(UiText.Message(Key.METHOD_SHELL_TMP), second.label)
        assertEquals(UiText.Literal("legacy raw summary"), second.value)
        assertEquals(UiText.Literal("/sys raw line"), second.detail)
        assertTrue(second.detailMonospace)
    }

    private fun report(stage: MountStage, findings: List<MountFinding> = emptyList(),
        impacts: List<MountImpact> = emptyList(), methods: List<MountMethodResult> = emptyList(),
        error: String? = null, denied: Int = 0) = MountReport(
        stage = stage, nativeAvailable = stage == MountStage.READY, mountsReadable = stage == MountStage.READY,
        mountInfoReadable = true, mapsReadable = true, filesystemsReadable = true, initNamespaceReadable = false,
        statxSupported = true, permissionTotal = 4, permissionDenied = denied, permissionAccessible = 4 - denied,
        mountEntryCount = 32, mountInfoEntryCount = 40, mapLineCount = 128, earlyPreloadAvailable = false,
        earlyPreloadDetected = false, earlyPreloadContextValid = false, earlyPreloadFindingCount = 0,
        findings = findings, impacts = impacts, methods = methods, errorMessage = error,
    )

    private fun com.eltavine.duckdetector.features.mount.presentation.model.MountCardCopy.impactsOnlyTyped(): Boolean =
        impactItems.isNotEmpty() && impactItems.all { it.text is UiText.Message } &&
            headerFacts.any { it.fact == MountHeaderFact.COVERAGE && it.value == UiText.Message(Key.VALUE_PENDING) }
}
