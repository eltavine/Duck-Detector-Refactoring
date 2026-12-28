/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */
package com.eltavine.duckdetector.features.mount.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.mount.domain.MountCopyJoin
import com.eltavine.duckdetector.features.mount.domain.MountCopyPart
import com.eltavine.duckdetector.features.mount.domain.MountCopyPartKind
import com.eltavine.duckdetector.features.mount.domain.MountCopyWrapKind
import com.eltavine.duckdetector.features.mount.domain.MountFinding
import com.eltavine.duckdetector.features.mount.domain.MountFindingDetailKind
import com.eltavine.duckdetector.features.mount.domain.MountFindingGroup
import com.eltavine.duckdetector.features.mount.domain.MountFindingSeverity
import com.eltavine.duckdetector.features.mount.presentation.copy.MountCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

class MountCopyPartRendererTest {
    @Test
    fun `every copy part kind has its own catalog key and typed mapping`() {
        val keys = MountCopyKey.entries.filter { it.name.startsWith("PART_") }
            .associateBy { it.name.removePrefix("PART_") }
        for (kind in MountCopyPartKind.entries) {
            val key = keys[kind.name] ?: error("missing PART_ key for $kind")
            val args = listOf("raw:${kind.ordinal}")
            val expected = UiText.Message(key, args.map { TextArg.Literal(it) })
            assertEquals(kind.name, expected, MountCopyPartRenderer.render(MountCopyPart.Fixed(kind, args)))
        }
        assertEquals(MountCopyPartKind.entries.size, keys.size)
        for (kind in MountCopyPartKind.entries) {
            assertEquals(kind, MountCopyPartKind.fromCode(kind.name))
        }
        assertEquals(null, MountCopyPartKind.fromCode("UNKNOWN_PART"))
    }

    @Test
    fun `raw fragments and joins stay nested instead of being flattened into literals`() {
        assertEquals(UiText.Literal("42"), MountCopyPartRenderer.render(MountCopyPart.Raw("42")))
        assertEquals(UiText.Literal(""), MountCopyPartRenderer.render(MountCopyPart.Join(MountCopyJoin.SENTENCE, emptyList())))

        val fixed = MountCopyPart.Fixed(MountCopyPartKind.NATIVE_MOUNT_ID_BIT4, listOf("p:4"))
        val raw = MountCopyPart.Raw("mnt_id=42")
        val renderedFixed = MountCopyPartRenderer.render(fixed)
        val renderedRaw = MountCopyPartRenderer.render(raw)
        assertNotNull(renderedFixed as? UiText.Message)
        assertEquals(UiText.Literal("mnt_id=42"), renderedRaw)
        val sentence = UiText.Message(
            MountCopyKey.FINDING_DETAIL_PART_JOIN,
            listOf(TextArg.Nested(renderedFixed), TextArg.Nested(renderedRaw)),
        )
        assertEquals(sentence, MountCopyPartRenderer.render(MountCopyPart.Join(MountCopyJoin.SENTENCE, listOf(fixed, raw))))

        val second = MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_STALE_CONTEXT)
        val pipeParts = listOf(fixed, raw, second).map { MountCopyPartRenderer.render(it) }
            .reduce { acc, item ->
                UiText.Message(
                    MountCopyKey.FINDING_DETAIL_PRELOAD_JOIN,
                    listOf(TextArg.Nested(acc), TextArg.Nested(item)),
                )
            }
        assertEquals(pipeParts, MountCopyPartRenderer.render(MountCopyPart.Join(MountCopyJoin.PIPE, listOf(fixed, raw, second))))
    }

    @Test
    fun `preload and runtime wrappers keep the raw body nested`() {
        val body = MountCopyPart.Raw("Source=startup preload")
        val nested = TextArg.Nested(UiText.Literal("Source=startup preload"))
        assertEquals(
            UiText.Message(MountCopyKey.FINDING_DETAIL_MERGED_STARTUP_ONLY, listOf(nested)),
            MountCopyPartRenderer.render(MountCopyPart.Wrap(MountCopyWrapKind.STARTUP_PRELOAD, body)),
        )
        assertEquals(
            UiText.Message(MountCopyKey.FINDING_DETAIL_RUNTIME_PART, listOf(nested)),
            MountCopyPartRenderer.render(MountCopyPart.Wrap(MountCopyWrapKind.RUNTIME_MOUNTINFO, body)),
        )
    }

    @Test
    fun `copy detail takes precedence over legacy fixed detail arguments`() {
        val legacy = MountFinding(
            id = "early_preload_mount_id_loophole",
            label = "Mount ID loophole",
            value = "Startup preload",
            group = MountFindingGroup.CONSISTENCY,
            severity = MountFindingSeverity.INFO,
            detail = "Source=startup preload",
            detailKind = MountFindingDetailKind.PRELOAD_MOUNT_ID,
        )
        val mapper = MountFindingCopyMapper()
        assertEquals(UiText.Literal("Source=startup preload"), mapper.detail(legacy))

        val fixed = MountCopyPart.Fixed(MountCopyPartKind.PRELOAD_SOURCE)
        val copied = legacy.copy(copyDetail = MountCopyPart.Wrap(MountCopyWrapKind.STARTUP_PRELOAD, fixed))
        val expected = UiText.Message(
            MountCopyKey.FINDING_DETAIL_MERGED_STARTUP_ONLY,
            listOf(TextArg.Nested(UiText.Message(MountCopyKey.PART_PRELOAD_SOURCE, emptyList()))),
        )
        assertEquals(expected, mapper.detail(copied))
    }
}
