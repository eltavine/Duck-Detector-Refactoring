/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.tee.data.report

import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.features.tee.domain.TeeVerdict
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCheckValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCryptoCheckCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeProducerCopyCoverageTest {

    @Test
    fun `check fragments keep raw diagnostics as literal arguments`() {
        val raw: TeeTextArg = DomainCopyArg.Literal("Binder: DEAD_OBJECT")
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeCheckValueCopyKey.CHK_DID_NOT_COMPLETE, listOf(raw)),
            checkValue(TeeCheckValueCopyKey.CHK_DID_NOT_COMPLETE, raw),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeCheckValueCopyKey.CHK_GRANT_FAILED, listOf(raw)),
            checkValue(TeeCheckValueCopyKey.CHK_GRANT_FAILED, raw),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeCheckValueCopyKey.CHK_CLEAN),
            checkValue(TeeCheckValueCopyKey.CHK_CLEAN),
        )
        assertEquals(
            DomainCopyText.Message<TeeCopyKey>(TeeCheckValueCopyKey.CHK_SC_THRESHOLD, listOf(DomainCopyArg.Literal("1.25"))),
            checkValue(TeeCheckValueCopyKey.CHK_SC_THRESHOLD, DomainCopyArg.Literal("1.25")),
        )
    }

    @Test
    fun `every crypto check display name has its own typed message`() {
        val reached = TeeCryptoCheckCopyKey.entries.map { key ->
            val text = cryptoCheckName(key) as DomainCopyText.Message<TeeCopyKey>
            assertEquals(key, text.key)
            assertTrue(text.args.isEmpty())
            text.key
        }
        assertEquals(TeeCryptoCheckCopyKey.entries, reached)
    }

    @Test
    fun `reduced report attaches typed copy to every evidence item and signal`() {
        val report = TeeReportReducer().reduce(baseArtifacts())
        val items = report.sections.flatMap { it.items }
        assertTrue(items.isNotEmpty())
        items.forEach { item ->
            assertNotNull("${item.title} / ${item.body} lost its typed copy", item.copy)
        }
        assertTrue(report.sections.all { it.titleCopy is DomainCopyText.Message<TeeCopyKey> })
        assertTrue(report.signals.isNotEmpty())
        report.signals.forEach { signal ->
            assertNotNull("${signal.label} / ${signal.value} lost its typed copy", signal.copy)
        }
        val reportCopy = report.copy ?: error("report lost typed copy")
        assertNotNull(reportCopy.summary)
        // A typed top indicator lets the summary quote it instead of falling back to English.
        val summary = summaryCopyFor(
            TeeVerdict.CONSISTENT, baseArtifacts(), emptyList(), emptyList(), items,
            nativeProbesAvailable = true,
        ) as DomainCopyText.Message<TeeCopyKey>
        assertEquals(TeeReportCopyKey.SUMMARY_CONSISTENT_WITH_INDICATOR, summary.key)
        assertEquals(1, summary.args.filterIsInstance<DomainCopyArg.Nested<*>>().size)
    }
}
