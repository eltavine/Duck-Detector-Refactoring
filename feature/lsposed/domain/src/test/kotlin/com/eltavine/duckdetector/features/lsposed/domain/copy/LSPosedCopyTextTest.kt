/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.lsposed.domain.copy

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LSPosedCopyTextTest {

    @Test
    fun `literal keeps runtime text verbatim without creating a copy key`() {
        val raw = "/data/adb/lspd/service.dex: {\"pid\":42}\n"
        assertEquals(DomainCopyText.Literal(raw), lsposedLiteral(raw))
    }

    @Test
    fun `message preserves key argument order and nested descriptors`() {
        val text = lsposedText(
            LSPosedCopyKey.SD_CLASSLOADER_TOKEN,
            lsposedLiteral("LSPosedClassLoader@1a2b"),
            lsposedText(LSPosedCopyKey.VALUE_CLEAN),
        ) as DomainCopyText.Message

        assertEquals(LSPosedCopyKey.SD_CLASSLOADER_TOKEN, text.key)
        assertEquals(
            listOf(
                DomainCopyArg.Nested(DomainCopyText.Literal("LSPosedClassLoader@1a2b")),
                DomainCopyArg.Nested(DomainCopyText.Message(LSPosedCopyKey.VALUE_CLEAN)),
            ),
            text.args,
        )
    }

    @Test
    fun `counted message puts typed count first and preserves following arguments`() {
        val text = lsposedCountedText(
            LSPosedCopyKey.HEAP_ASSESSMENT_DETAIL,
            7,
            lsposedLiteral("reason"),
        ) as DomainCopyText.Message

        assertEquals(LSPosedCopyKey.HEAP_ASSESSMENT_DETAIL, text.key)
        assertEquals(
            listOf(
                DomainCopyArg.Count(7L),
                DomainCopyArg.Nested(DomainCopyText.Literal("reason")),
            ),
            text.args,
        )
    }

    @Test
    fun `plural stores both typed count and count argument`() {
        val text = lsposedPlural(LSPosedCopyKey.MS_HIT, 3, lsposedLiteral("extra")) as DomainCopyText.Plural

        assertEquals(LSPosedCopyKey.MS_HIT, text.key)
        assertEquals(3L, text.count)
        assertEquals(
            listOf(DomainCopyArg.Count(3L), DomainCopyArg.Nested(DomainCopyText.Literal("extra"))),
            text.args,
        )
    }

    @Test
    fun `resource names are stable unique lowercase stems under feature prefix`() {
        val names = LSPosedCopyKey.entries.map { it.resourceName }
        assertEquals(names.size, names.toSet().size)
        assertTrue(names.all { it.startsWith("lsposed_copy_") && it == it.lowercase() })
        assertEquals("lsposed_copy_title", LSPosedCopyKey.TITLE.resourceName)
        assertEquals("lsposed_copy_ms_hit", LSPosedCopyKey.MS_HIT.resourceName)
    }
}
