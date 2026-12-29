/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 */

package com.eltavine.duckdetector.features.virtualization.presentation.copy

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyId
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopySeparator
import com.eltavine.duckdetector.features.virtualization.domain.VirtualizationCopyText
import com.eltavine.duckdetector.features.virtualization.domain.countArg
import com.eltavine.duckdetector.features.virtualization.domain.message
import com.eltavine.duckdetector.features.virtualization.domain.plural
import com.eltavine.duckdetector.features.virtualization.domain.rawArg
import com.eltavine.duckdetector.features.virtualization.domain.textArg
import org.junit.Assert.assertEquals
import org.junit.Test

class VirtualizationCopyMapperTest {
    @Test
    fun `every semantic id maps to a distinct same-named presentation key`() {
        val keys = VirtualizationCopyId.entries.map(VirtualizationCopyMapper::key)

        assertEquals(VirtualizationCopyId.entries.size, keys.toSet().size)
        assertEquals(VirtualizationCopyKey.entries.toSet(), keys.toSet())
    }

    @Test
    fun `message converts raw count and nested arguments without parsing text`() {
        val nested = plural(VirtualizationCopyId.VALUE_HIT_COUNT, 3, countArg(3))
        val text = message(
            VirtualizationCopyId.CONSISTENCY_RESIDUE_DETAIL,
            rawArg("/data/local/tmp/raw path"),
            countArg(7),
            textArg(nested),
        )

        val mapped = VirtualizationCopyMapper.toUiText(text)

        mapped.assertMessage(
            VirtualizationCopyKey.CONSISTENCY_RESIDUE_DETAIL,
            listOf(
                TextArg.Literal("/data/local/tmp/raw path"),
                TextArg.Count(7),
                TextArg.Nested(UiText.Plural(VirtualizationCopyKey.VALUE_HIT_COUNT, 3, listOf(TextArg.Count(3)))),
            ),
        )
    }

    @Test
    fun `plural keeps numeric count and all typed arguments`() {
        val text = plural(
            VirtualizationCopyId.METHOD_SUMMARY_HITS,
            42,
            rawArg("keep raw"),
            countArg(42),
        )

        val mapped = VirtualizationCopyMapper.toUiText(text)

        mapped.assertPlural(
            VirtualizationCopyKey.METHOD_SUMMARY_HITS,
            42,
            listOf(TextArg.Literal("keep raw"), TextArg.Count(42)),
        )
    }

    @Test
    fun `all separators map to their join key and preserve part order`() {
        val separators = mapOf(
            VirtualizationCopySeparator.INLINE to VirtualizationCopyKey.JOIN_INLINE,
            VirtualizationCopySeparator.LINE to VirtualizationCopyKey.JOIN_LINES,
            VirtualizationCopySeparator.BLOCK to VirtualizationCopyKey.JOIN_BLOCKS,
            VirtualizationCopySeparator.COMMA to VirtualizationCopyKey.JOIN_COMMA,
        )
        for ((separator, key) in separators) {
            val text = DomainCopyText.Join<VirtualizationCopyId>(
                parts = listOf(
                    DomainCopyText.Literal("alpha"),
                    DomainCopyText.Message(VirtualizationCopyId.VALUE_LOADED),
                    DomainCopyText.Literal("omega"),
                ),
                separator = separator,
            )

            val mapped = VirtualizationCopyMapper.toUiText(text)

            assertEquals(listOf(key, key, VirtualizationCopyKey.VALUE_LOADED), mapped.keysInOrder())
            assertEquals(
                listOf("alpha", "omega"),
                mapped.nodes().filterIsInstance<UiText.Literal>().map { it.value },
            )
            val outer = mapped.asMessage()
            assertEquals(key, outer.key)
            val left = (outer.args[0] as TextArg.Nested).text
            assertEquals(key, left.asMessage().key)
            assertEquals(
                listOf("omega"),
                (outer.args[1] as TextArg.Nested).text.nodes()
                    .filterIsInstance<UiText.Literal>().map { it.value },
            )
        }
    }

    @Test
    fun `join handles empty and single part lists without inventing separators`() {
        val empty = DomainCopyText.Join<VirtualizationCopyId>(emptyList(), VirtualizationCopySeparator.COMMA)
        val single = DomainCopyText.Join<VirtualizationCopyId>(
            listOf(DomainCopyText.Message(VirtualizationCopyId.TITLE)),
            VirtualizationCopySeparator.BLOCK,
        )

        VirtualizationCopyMapper.toUiText(empty).assertLiteral("")
        VirtualizationCopyMapper.toUiText(single).assertMessage(VirtualizationCopyKey.TITLE)
    }

    @Test
    fun `resolve helpers prefer typed copy over canonical literals and keep fallback raw`() {
        val descriptor = DomainCopyText.Message(VirtualizationCopyId.SUMMARY_FAILED_FALLBACK)

        val preferred = VirtualizationCopyMapper.resolve(descriptor, "canonical fallback")
        preferred.assertMessage(VirtualizationCopyKey.SUMMARY_FAILED_FALLBACK)

        VirtualizationCopyMapper.resolve(null, "/raw/error text").assertLiteral("/raw/error text")
        assertEquals(UiText.Literal("/raw/detail"), VirtualizationCopyMapper.resolveOptional(null, "/raw/detail"))
        assertEquals(null, VirtualizationCopyMapper.resolveOptional(null, null))

        val optionalCopy = VirtualizationCopyMapper.resolveOptional(descriptor, "ignored canonical detail")
        XCTAssertCopy(optionalCopy, VirtualizationCopyKey.SUMMARY_FAILED_FALLBACK)
    }

    private fun XCTAssertCopy(text: UiText?, key: VirtualizationCopyKey) {
        assertEquals(key, (text as UiText.Message).key)
    }
}
