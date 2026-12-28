/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.eltavine.duckdetector.features.virtualization.presentation.copy

import com.eltavine.duckdetector.capability.packageinventory.domain.InstalledPackageVisibility
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.rawArg
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationMethodOutcome
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationReport
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalSeverity
import com.eltavine.duckdetector.features.virtualization.presentation.model.VirtualizationRowCopy
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup.ENVIRONMENT
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup.HOST_APPS
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup.RUNTIME
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup.CONSISTENCY
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup.TRANSLATION
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationSignalGroup.HONEYPOT
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VirtualizationCardRowsCopyMapperTest {
    private val placeholders = listOf(
        labelText(VirtualizationCopyId.TITLE),
        labelText(VirtualizationCopyId.SUBTITLE_LOADING),
    ).map(VirtualizationCopyMapper::toUiText)

    @Test
    fun `loading and failed sections emit typed pending and error rows`() {
        val loading = VirtualizationReport.loading()
        val failed = VirtualizationReport.failed("/raw/error")

        for (groups in listOf(
            listOf(ENVIRONMENT, TRANSLATION),
            listOf(RUNTIME),
            listOf(CONSISTENCY),
            listOf(HONEYPOT),
            listOf(HOST_APPS),
        )) {
            VirtualizationCardRowsCopyMapper.signals(loading, groups, placeholders).forEach {
                it.value.assertMessage(VirtualizationCopyKey.VALUE_PENDING)
                assertStatus(it.status, DetectionSeverity.INFO, InfoKind.SUPPORT)
            }
            VirtualizationCardRowsCopyMapper.signals(failed, groups, placeholders).forEach {
                it.value.assertMessage(VirtualizationCopyKey.VALUE_ERROR)
                assertStatus(it.status, DetectionSeverity.INFO, InfoKind.ERROR)
            }
        }
        assertEquals(2, VirtualizationCardRowsCopyMapper.signals(failed, listOf(ENVIRONMENT), placeholders).size)

        val loadingMethods = VirtualizationCardRowsCopyMapper.methods(loading)
        val failedMethods = VirtualizationCardRowsCopyMapper.methods(failed)
        assertEquals((1..13).map { VirtualizationCopyKey.METHOD_PROPERTIES_BUILD }.size, loadingMethods.size)
        assertEquals(loadingMethods.map { it.label.asMessage().key }, failedMethods.map { it.label.asMessage().key })
        loadingMethods.forEach {
            it.value.assertMessage(VirtualizationCopyKey.VALUE_PENDING)
            assertStatus(it.status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        }
        failedMethods.forEach {
            it.value.assertMessage(VirtualizationCopyKey.VALUE_FAILED)
            assertStatus(it.status, DetectionSeverity.INFO, InfoKind.ERROR)
        }

        val loadingScan = VirtualizationCardRowsCopyMapper.scan(loading)
        val failedScan = VirtualizationCardRowsCopyMapper.scan(failed)
        assertEquals((1..22).map { VirtualizationCopyKey.SCAN_STARTUP_PRELOAD }.size, loadingScan.size)
        assertEquals(loadingScan.map { it.label.asMessage().key }, failedScan.map { it.label.asMessage().key })
        loadingScan.forEach { it.value.assertMessage(VirtualizationCopyKey.VALUE_PENDING) }
        failedScan.forEach {
            it.value.assertMessage(VirtualizationCopyKey.VALUE_ERROR)
            assertStatus(it.status, DetectionSeverity.INFO, InfoKind.ERROR)
        }
    }

    @Test
    fun `ready empty signal groups use a typed clean row`() {
        val report = readyReport(signals = listOf(signal(group = HOST_APPS)))

        val rows = VirtualizationCardRowsCopyMapper.signals(report, listOf(ENVIRONMENT), placeholders)

        assertEquals(1, rows.size)
        rows.forEach { row ->
            row.label.assertMessage(VirtualizationCopyKey.ROW_STATUS)
            row.value.assertMessage(VirtualizationCopyKey.ROW_CLEAN)
            row.detail!!.assertMessage(VirtualizationCopyKey.ROW_EMPTY_DETAIL)
            assertStatus(row.status, DetectionSeverity.ALL_CLEAR)
        }
    }

    @Test
    fun `signal rows resolve typed copy then fall back to raw values and preserve monospace`() {
        val rawDetail = "/proc/self/maps raw detail"
        val report = readyReport(
            signals = listOf(
                signal(
                    id = "danger",
                    label = "canonical danger label",
                    value = "canonical danger value",
                    severity = VirtualizationSignalSeverity.DANGER,
                    detail = rawDetail,
                    detailMonospace = true,
                    labelCopy = copyMessage(VirtualizationCopyId.SIGNAL_LABEL_SACRIFICIAL_FORMAT, rawArg("raw-label")),
                    valueCopy = copyMessage(VirtualizationCopyId.VALUE_DANGER),
                    detailCopy = copyMessage(
                        VirtualizationCopyId.SIGNAL_BUILD_STRONG_TOKEN_DETAIL,
                        rawArg("token"),
                        rawArg("prop"),
                        rawArg("value"),
                    ),
                ),
                signal(
                    id = "warning",
                    label = "  raw warning label  ",
                    value = "raw warning value",
                    severity = VirtualizationSignalSeverity.WARNING,
                    detail = rawDetail,
                ),
                signal(
                    id = "info",
                    label = "canonical info label",
                    value = "canonical info value",
                    severity = VirtualizationSignalSeverity.INFO,
                    detail = "raw info detail",
                    detailMonospace = true,
                    labelCopy = labelText(VirtualizationCopyId.TITLE),
                    valueCopy = labelText(VirtualizationCopyId.VALUE_PRESENT),
                ),
                signal(
                    id = "safe",
                    label = "raw safe label",
                    value = "raw safe value",
                    severity = VirtualizationSignalSeverity.SAFE,
                ),
                signal(id = "other-group", group = HOST_APPS, severity = VirtualizationSignalSeverity.DANGER),
            ),
        )

        val rows = VirtualizationCardRowsCopyMapper.signals(report, listOf(ENVIRONMENT), placeholders)

        assertEquals(4, rows.size)
        rows[0].label.assertMessage(
            VirtualizationCopyKey.SIGNAL_LABEL_SACRIFICIAL_FORMAT,
            listOf(TextArg.Literal("raw-label")),
        )
        rows[0].value.assertMessage(VirtualizationCopyKey.VALUE_DANGER)
        rows[0].detail!!.assertMessage(
            VirtualizationCopyKey.SIGNAL_BUILD_STRONG_TOKEN_DETAIL,
            listOf(TextArg.Literal("token"), TextArg.Literal("prop"), TextArg.Literal("value")),
        )
        assertTrue(rows[0].detailMonospace)
        assertStatus(rows[0].status, DetectionSeverity.DANGER)

        rows[1].label.assertLiteral("  raw warning label  ")
        rows[1].value.assertLiteral("raw warning value")
        rows[1].detail!!.assertLiteral(rawDetail)
        assertFalse(rows[1].detailMonospace)
        assertStatus(rows[1].status, DetectionSeverity.WARNING)

        rows[2].label.assertMessage(VirtualizationCopyKey.TITLE)
        rows[2].value.assertMessage(VirtualizationCopyKey.VALUE_PRESENT)
        rows[2].detail!!.assertLiteral("raw info detail")
        assertTrue(rows[2].detailMonospace)
        assertStatus(rows[2].status, DetectionSeverity.INFO, InfoKind.SUPPORT)

        rows[3].label.assertLiteral("raw safe label")
        rows[3].value.assertLiteral("raw safe value")
        assertNull(rows[3].detail)
        assertFalse(rows[3].detailMonospace)
        assertStatus(rows[3].status, DetectionSeverity.ALL_CLEAR)
    }

    @Test
    fun `method rows resolve copies preserve fallbacks and map all outcomes`() {
        val outcomes = listOf(
            VirtualizationMethodOutcome.DANGER,
            VirtualizationMethodOutcome.WARNING,
            VirtualizationMethodOutcome.INFO,
            VirtualizationMethodOutcome.SUPPORT,
            VirtualizationMethodOutcome.CLEAN,
        )
        val methods = outcomes.mapIndexed { index, outcome ->
            if (index == 0) {
                method(
                    label = "canonical method label",
                    summary = "canonical method summary",
                    outcome = outcome,
                    detail = "raw method detail",
                    labelCopy = copyMessage(VirtualizationCopyId.METHOD_PROPERTIES_BUILD),
                    summaryCopy = copyPlural(VirtualizationCopyId.METHOD_SUMMARY_HITS, index, rawArg("raw-count"), countArg(index)),
                    detailCopy = copyMessage(VirtualizationCopyId.METHOD_PROPERTIES_DETAIL_FAILURE, rawArg("raw-error")),
                )
            } else {
                method(
                    label = "raw method label $index",
                    summary = "raw method summary $index",
                    outcome = outcome,
                    detail = "raw method detail $index",
                )
            }
        }

        val rows = VirtualizationCardRowsCopyMapper.methods(readyReport(methods = methods))

        assertEquals(5, rows.size)
        assertTrue(rows.all { it.detailMonospace })
        rows[0].label.assertMessage(VirtualizationCopyKey.METHOD_PROPERTIES_BUILD)
        rows[0].value.assertPlural(
            VirtualizationCopyKey.METHOD_SUMMARY_HITS,
            0,
            listOf(TextArg.Literal("raw-count"), TextArg.Count(0)),
        )
        rows[0].detail!!.assertMessage(
            VirtualizationCopyKey.METHOD_PROPERTIES_DETAIL_FAILURE,
            listOf(TextArg.Literal("raw-error")),
        )
        rows.drop(1).forEachIndexed { offset, row ->
            val index = offset + 1
            row.label.assertLiteral("raw method label $index")
            row.value.assertLiteral("raw method summary $index")
            row.detail!!.assertLiteral("raw method detail $index")
        }
        assertStatus(rows[0].status, DetectionSeverity.DANGER)
        assertStatus(rows[1].status, DetectionSeverity.WARNING)
        assertStatus(rows[2].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        assertStatus(rows[3].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        assertStatus(rows[4].status, DetectionSeverity.ALL_CLEAR)
    }

    @Test
    fun `full scan maps every labelled availability and count row`() {
        val report = readyReport().copy(packageVisibility = InstalledPackageVisibility.FULL)

        val rows = VirtualizationCardRowsCopyMapper.scan(report)

        assertEquals(SCAN_LABELS, rows.map { it.label.asMessage().key })
        rows.forEach { assertNull(it.detail); assertFalse(it.detailMonospace) }
        listOf(0, 2, 3, 8, 12).forEach {
            rows[it].value.assertMessage(VirtualizationCopyKey.VALUE_READY)
            assertStatus(rows[it].status, DetectionSeverity.ALL_CLEAR)
        }
        rows[1].value.assertMessage(VirtualizationCopyKey.VALUE_YES)
        assertStatus(rows[1].status, DetectionSeverity.ALL_CLEAR)
        rows[4].value.assertMessage(VirtualizationCopyKey.VALUE_FULL)
        assertStatus(rows[4].status, DetectionSeverity.ALL_CLEAR)
        rows[20].value.assertMessage(VirtualizationCopyKey.VALUE_READY)
        assertStatus(rows[20].status, DetectionSeverity.ALL_CLEAR)
        listOf(5, 6, 7, 9).forEach {
            rows[it].value.assertCount(0)
            assertStatus(rows[it].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        }
        listOf(10, 11, 13, 14, 15, 16, 17, 18, 19, 21).forEach {
            rows[it].value.assertCount(0)
            assertStatus(rows[it].status, DetectionSeverity.ALL_CLEAR)
        }
    }

    @Test
    fun `reduced scan maps unavailable rows numeric counts and positive hit warnings`() {
        val report = readyReport(coverage = false).copy(
            packageVisibility = InstalledPackageVisibility.RESTRICTED,
            mapLineCount = 81,
            fdCount = 17,
            mountInfoCount = 31,
            dexPathEntryCount = 5,
            dexPathHitCount = 2,
            uidIdentityHitCount = 1,
            mountAnchorDriftCount = 3,
            environmentHitCount = 4,
            translationHitCount = 5,
            runtimeArtifactHitCount = 6,
            consistencyHitCount = 7,
            isolatedConsistencyHitCount = 1,
            honeypotHitCount = 2,
            syscallPackHitCount = 8,
        )

        val rows = VirtualizationCardRowsCopyMapper.scan(report)

        assertEquals(SCAN_LABELS, rows.map { it.label.asMessage().key })
        listOf(0, 2, 3, 8, 12).forEach {
            rows[it].value.assertMessage(VirtualizationCopyKey.VALUE_UNAVAILABLE)
            assertStatus(rows[it].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        }
        rows[1].value.assertMessage(VirtualizationCopyKey.VALUE_NO)
        assertStatus(rows[1].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        rows[4].value.assertMessage(VirtualizationCopyKey.VALUE_SCOPED)
        assertStatus(rows[4].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
        rows[20].value.assertMessage(VirtualizationCopyKey.VALUE_UNSUPPORTED)
        assertStatus(rows[20].status, DetectionSeverity.INFO, InfoKind.SUPPORT)

        val counts = mapOf(
            5 to 81, 6 to 17, 7 to 31, 9 to 5, 10 to 2, 11 to 1, 13 to 3, 14 to 4,
            15 to 5, 16 to 6, 17 to 7, 18 to 1, 19 to 2, 21 to 8,
        )
        counts.forEach { (index, value) ->
            rows[index].value.assertCount(value.toLong())
            if (index in listOf(5, 6, 7, 9)) {
                assertStatus(rows[index].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
            } else {
                assertStatus(rows[index].status, DetectionSeverity.WARNING)
            }
        }
    }

    @Test
    fun `unknown package visibility uses unknown row without claiming full support`() {
        val rows = VirtualizationCardRowsCopyMapper.scan(
            readyReport(coverage = false).copy(packageVisibility = InstalledPackageVisibility.UNKNOWN),
        )

        rows[4].value.assertMessage(VirtualizationCopyKey.VALUE_UNKNOWN)
        assertStatus(rows[4].status, DetectionSeverity.INFO, InfoKind.SUPPORT)
    }

    private fun com.eltavine.duckdetector.core.copy.UiText.assertCount(expected: Long) {
        assertMessage(VirtualizationCopyKey.VALUE_COUNT, listOf(TextArg.Count(expected)))
    }

    private companion object {
        val SCAN_LABELS = listOf(
            VirtualizationCopyKey.SCAN_STARTUP_PRELOAD,
            VirtualizationCopyKey.SCAN_PRELOAD_CONTEXT,
            VirtualizationCopyKey.SCAN_CROSS_PROCESS_HELPER,
            VirtualizationCopyKey.SCAN_ISOLATED_HELPER,
            VirtualizationCopyKey.SCAN_PACKAGE_VISIBILITY,
            VirtualizationCopyKey.SCAN_MAPS_SCANNED,
            VirtualizationCopyKey.SCAN_FD_ENTRIES,
            VirtualizationCopyKey.SCAN_MOUNTINFO_LINES,
            VirtualizationCopyKey.SCAN_EGL_RENDERER,
            VirtualizationCopyKey.SCAN_DEX_PATHS,
            VirtualizationCopyKey.SCAN_DEX_PATH_HITS,
            VirtualizationCopyKey.SCAN_UID_IDENTITY_HITS,
            VirtualizationCopyKey.SCAN_MOUNT_NAMESPACE,
            VirtualizationCopyKey.SCAN_MOUNT_ANCHOR_DRIFT,
            VirtualizationCopyKey.SCAN_ENVIRONMENT_HITS,
            VirtualizationCopyKey.SCAN_TRANSLATION_HITS,
            VirtualizationCopyKey.SCAN_RUNTIME_HITS,
            VirtualizationCopyKey.SCAN_CONSISTENCY_HITS,
            VirtualizationCopyKey.SCAN_ISOLATED_CONSISTENCY,
            VirtualizationCopyKey.SCAN_HONEYPOT_HITS,
            VirtualizationCopyKey.SCAN_SYSCALL_PACK,
            VirtualizationCopyKey.SCAN_SYSCALL_PACK_HITS,
        )
    }
}
