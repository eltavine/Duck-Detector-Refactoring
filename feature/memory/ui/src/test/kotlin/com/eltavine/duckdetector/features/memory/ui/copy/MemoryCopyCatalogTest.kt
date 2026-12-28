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

package com.eltavine.duckdetector.features.memory.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyKey
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryNativeCopyKey
import com.eltavine.duckdetector.features.memory.ui.R
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MemoryCopyCatalogTest {

    @Test
    fun `catalog exhaustively binds every copy key to its own feature resource`() {
        assertEquals(129, MemoryCopyKey.entries.size)
        assertEquals(
            MemoryCopyKey.entries.toSet() + MemoryNativeCopyKey.entries,
            MemoryCopyCatalog.keys,
        )
        assertEquals(
            MemoryCopyKey.entries.size + MemoryNativeCopyKey.entries.size,
            MemoryCopyCatalog.size,
        )
        assertFalse(MemoryCopyCatalog.isEmpty())

        val textIds = mutableListOf<Int>()
        val pluralIds = mutableListOf<Int>()
        val allIds = mutableListOf<Int>()
        for (key in MemoryCopyKey.entries) {
            val entry = requireNotNull(MemoryCopyCatalog[key]) { "Missing copy binding for $key" }
            when (entry) {
                is CopyEntry.Text -> {
                    assertFalse("$key must bind to an Android string resource", key in PLURAL_KEYS)
                    assertTrue("$key must have a nonzero string resource id", entry.resourceId != 0)
                    textIds += entry.resourceId
                    allIds += entry.resourceId
                }
                is CopyEntry.Plural -> {
                    assertTrue("$key must bind to an Android plurals resource", key in PLURAL_KEYS)
                    assertTrue("$key must have a nonzero plural resource id", entry.resourceId != 0)
                    pluralIds += entry.resourceId
                    allIds += entry.resourceId
                }
            }
        }
        assertEquals(123, textIds.size)
        assertEquals(6, pluralIds.size)
        assertEquals(129, textIds.size + pluralIds.size)
        assertEquals(textIds.size, textIds.toSet().size)
        assertEquals(pluralIds.size, pluralIds.toSet().size)
        assertEquals(allIds.size, allIds.toSet().size)
        assertEquals(
            setOf(
                MemoryCopyKey.VERDICT_DANGER,
                MemoryCopyKey.PLURAL_HITS,
                MemoryCopyKey.PLURAL_SLABS,
                MemoryCopyKey.ALERT_JUMP_DETAIL,
                MemoryCopyKey.ALERT_SLAB_TITLE,
                MemoryCopyKey.ALERT_SLAB_DETAIL,
            ),
            MemoryCopyKey.entries.filterTo(mutableSetOf()) { MemoryCopyCatalog[it] is CopyEntry.Plural },
        )
        assertEquals(
            R.string.memory_copy_title,
            (MemoryCopyCatalog[MemoryCopyKey.TITLE] as CopyEntry.Text).resourceId,
        )
        assertEquals(
            R.string.memory_copy_inspector_empty_summary,
            (MemoryCopyCatalog[MemoryCopyKey.INSPECTOR_EMPTY_SUMMARY] as CopyEntry.Text).resourceId,
        )
        assertEquals(
            R.plurals.memory_copy_verdict_danger,
            (MemoryCopyCatalog[MemoryCopyKey.VERDICT_DANGER] as CopyEntry.Plural).resourceId,
        )
        assertEquals(
            R.plurals.memory_copy_alert_slab_detail,
            (MemoryCopyCatalog[MemoryCopyKey.ALERT_SLAB_DETAIL] as CopyEntry.Plural).resourceId,
        )
    }

    @Test
    fun `catalog source binds every key to its own resource name and entry kind`() {
        val source = readSource(
            "feature/memory/ui/src/main/kotlin/com/eltavine/duckdetector/features/memory/ui/copy/MemoryCopyCatalog.kt",
        )
        val bindings = BINDING.findAll(source).associate { match ->
            val (key, entry, resourceType, resourceName) = match.destructured
            key to Triple(entry, resourceType, resourceName)
        }
        assertEquals(MemoryCopyKey.entries.size, bindings.size)
        for (key in MemoryCopyKey.entries) {
            val (entry, resourceType, resourceName) = bindings.getValue(key.name)
            val plural = key in PLURAL_KEYS
            assertEquals("$key entry kind", if (plural) "Plural" else "Text", entry)
            assertEquals("$key resource type", if (plural) "plurals" else "string", resourceType)
            assertEquals("$key resource name", "memory_copy_${key.name.lowercase()}", resourceName)
        }
    }

    @Test
    fun `catalog reports no entry for null and unrelated key types`() {
        val catalog = AndroidCopyCatalog.from(MemoryCopyKey.entries.toSet()) { key ->
            MemoryCopyCatalog[key]!!
        }
        assertEquals(MemoryCopyKey.entries.size, catalog.size)
        MemoryCopyKey.entries.forEach { key ->
            assertEquals(MemoryCopyCatalog[key], catalog[key])
        }
        assertNull(MemoryCopyCatalog[ForeignKey.FOREIGN])
        assertNull(catalog[ForeignKey.FOREIGN])
    }

    @Test
    fun `card and feature bind the memory catalog and render through their owned copy catalog`() {
        val card = readSource(
            "feature/memory/ui/src/main/kotlin/com/eltavine/duckdetector/features/memory/ui/card/MemoryDetectorCard.kt",
        )
        val feature = readSource(
            "feature/memory/ui/src/main/kotlin/com/eltavine/duckdetector/features/memory/ui/MemoryDetectorFeature.kt",
        )
        assertFalse(card.contains("DetectorCopyScope"))
        assertTrue(feature.contains("copyCatalog = MemoryCopyCatalog"))
        val source = "$card\n$feature"
        assertFalse(Regex("""stringResource\s*\(""").containsMatchIn(source))
        assertFalse(source.contains("detector_copy_"))
        assertFalse(Regex("""R\.(string|plurals)\.memory_""").containsMatchIn(source))
        assertFalse(Regex("""memory_(section|metric|inspector)_""").containsMatchIn(source))
    }

    private fun resourceName(key: MemoryCopyKey): String =
        "memory_copy_${key.name.lowercase()}"

    private fun readSource(relativePath: String): String {
        var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (directory != null) {
            val candidate = File(directory, relativePath)
            if (candidate.isFile) return candidate.readText()
            directory = directory.parentFile
        }
        error("Cannot locate $relativePath from ${System.getProperty("user.dir")}")
    }

    private companion object {
        val BINDING = Regex(
            """MemoryCopyKey\.([A-Z0-9_]+)\s*->\s*CopyEntry\.(Text|Plural)\(\s*R\.(string|plurals)\.([a-z0-9_]+)\s*\)""",
        )
        val PLURAL_KEYS = setOf(
            MemoryCopyKey.VERDICT_DANGER,
            MemoryCopyKey.PLURAL_HITS,
            MemoryCopyKey.PLURAL_SLABS,
            MemoryCopyKey.ALERT_JUMP_DETAIL,
            MemoryCopyKey.ALERT_SLAB_TITLE,
            MemoryCopyKey.ALERT_SLAB_DETAIL,
        )
    }
}

private enum class ForeignKey : CopyKey {
    FOREIGN,
}
