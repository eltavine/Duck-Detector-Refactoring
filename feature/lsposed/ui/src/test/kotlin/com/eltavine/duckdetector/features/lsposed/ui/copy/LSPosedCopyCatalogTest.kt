/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.lsposed.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.core.ui.detector.CardDetectorFeature
import com.eltavine.duckdetector.features.lsposed.detector.LSPosedDetector
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyId
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.LSPosedUiCopyKey
import com.eltavine.duckdetector.features.lsposed.ui.detectorFeature
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedCopyCatalogTest {

    private val expectedPluralKeys = setOf(
        LSPosedCopyKey.CENSUS_OPEN_ACTION,
        LSPosedCopyKey.MS_EARLY_CLEAN_DIAG,
        LSPosedCopyKey.MS_EARLY_LIMITED_DIAG,
        LSPosedCopyKey.MS_GID_MISMATCH,
        LSPosedCopyKey.MS_GRANT_CLEAN,
        LSPosedCopyKey.MS_HIT,
        LSPosedCopyKey.MS_MODULE_COUNT,
        LSPosedCopyKey.MS_PACKAGE_INSTALLED,
        LSPosedCopyKey.MS_REVIEW,
        LSPosedCopyKey.MS_STACK_MATCHED,
        LSPosedCopyKey.MS_STRONG,
        LSPosedCopyKey.MS_WEAK,
        LSPosedCopyKey.SM_DIRTY_RULES,
        LSPosedCopyKey.SUBTITLE_UNIT_MANAGER,
        LSPosedCopyKey.SUBTITLE_UNIT_MODULE,
        LSPosedCopyKey.SUBTITLE_UNIT_NATIVE,
        LSPosedCopyKey.SUBTITLE_UNIT_POLICY,
        LSPosedCopyKey.SV_HIT_COUNT,
        LSPosedCopyKey.SV_LINE_COUNT,
        LSPosedCopyKey.VERDICT_HIGH_RISK,
        LSPosedCopyKey.VERDICT_WARNING_SIGNALS,
    )

    @Test
    fun `catalog binds every domain key exactly once`() {
        val domainKeys: List<LSPosedCopyId> = LSPosedCopyKey.entries + LSPosedRuntimeCopyKey.entries
        val catalogKeys = LSPosedCopyCatalog.keys.map { (it as LSPosedUiCopyKey).key }

        assertEquals(269, LSPosedCopyKey.entries.size)
        assertEquals(88, LSPosedRuntimeCopyKey.entries.size)
        assertEquals(domainKeys.size, domainKeys.toSet().size)
        assertEquals(domainKeys.toSet(), catalogKeys.toSet())
        assertEquals(domainKeys.size, catalogKeys.size)
        assertEquals(domainKeys.size, LSPosedCopyCatalog.size)
    }

    @Test
    fun `every key binds a nonzero feature resource of the expected kind`() {
        val domainKeys: List<LSPosedCopyId> = LSPosedCopyKey.entries + LSPosedRuntimeCopyKey.entries
        val resourceNames = domainKeys.map { LSPosedUiCopyKey(it).resourceName }
        assertEquals(resourceNames.size, resourceNames.toSet().size)
        assertTrue(resourceNames.all { it.startsWith("lsposed_copy_") })

        domainKeys.forEach { key ->
            val uiKey = LSPosedUiCopyKey(key)
            val entry = assertNotNullAndGet(LSPosedCopyCatalog[uiKey])
            assertEquals("lsposed_copy_${key.name.lowercase()}", uiKey.resourceName)
            if (key is LSPosedCopyKey && key in expectedPluralKeys) {
                assertTrue("$key must bind a plural", entry is CopyEntry.Plural)
                assertTrue("$key plural resource", (entry as CopyEntry.Plural).resourceId != 0)
            } else {
                assertTrue("$key must bind a string, got $entry", entry is CopyEntry.Text)
                assertTrue("$key string resource", (entry as CopyEntry.Text).resourceId != 0)
            }
        }
        assertEquals(248, LSPosedCopyKey.entries.count { it !in expectedPluralKeys })
        assertEquals(21, expectedPluralKeys.size)
    }

    @Test
    fun `runtime diagnostics have their own string-only resource namespace`() {
        LSPosedRuntimeCopyKey.entries.forEach { key ->
            val uiKey = LSPosedUiCopyKey(key)
            assertTrue(uiKey.resourceName.startsWith("lsposed_copy_rt_"))
            val entry = assertNotNullAndGet(LSPosedCopyCatalog[uiKey])
            assertTrue("$key must bind a string, got $entry", entry is CopyEntry.Text)
            assertTrue("$key must bind a nonzero resource", (entry as CopyEntry.Text).resourceId != 0)
            assertTrue(LSPosedUiCopyKey(LSPosedCopyKey.TITLE).resourceName != uiKey.resourceName)
        }
    }

    @Test
    fun `feature binds the lsposed catalog through CardDetectorFeature`() {
        val feature = detectorFeature as CardDetectorFeature<*, *>
        assertSame(LSPosedCopyCatalog, feature.copyCatalog)
        assertEquals(LSPosedDetector.id, feature.id)
    }

    private fun assertNotNullAndGet(entry: CopyEntry?): CopyEntry {
        assertNotNull(entry)
        return entry!!
    }
}
