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

package com.eltavine.duckdetector.features.heapresidue.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.heapresidue.presentation.copy.HeapResidueCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HeapResidueCopyCatalogTest {

    @Test
    fun `catalog binds exactly the heapresidue copy keys once each`() {
        assertEquals(77, HeapResidueCopyKey.entries.size)
        assertEquals(HeapResidueCopyKey.entries.toSet(), HeapResidueCopyCatalog.keys)
        assertEquals(HeapResidueCopyKey.entries.size, HeapResidueCopyCatalog.size)
        assertFalse(HeapResidueCopyCatalog.isEmpty())
    }

    @Test
    fun `every heapresidue copy key resolves to an entry`() {
        HeapResidueCopyKey.entries.forEach { key ->
            assertNotNull("No catalog entry for $key", HeapResidueCopyCatalog[key])
        }
    }

    @Test
    fun `only the six counted quantities are plural resources`() {
        val plurals = HeapResidueCopyKey.entries.filter { HeapResidueCopyCatalog[it] is CopyEntry.Plural }
        assertEquals(
            setOf(
                HeapResidueCopyKey.PLURAL_TRACES_COUNT,
                HeapResidueCopyKey.PLURAL_ARGUMENTS_COUNT,
                HeapResidueCopyKey.PLURAL_BYTES_COUNT,
                HeapResidueCopyKey.PLURAL_MILLIS_COUNT,
                HeapResidueCopyKey.PLURAL_GC_RUNS_COUNT,
                HeapResidueCopyKey.PLURAL_TARGET_TRACES_COUNT,
            ),
            plurals.toSet(),
        )
        HeapResidueCopyKey.entries
            .filter { it.name.startsWith("PLURAL_") }
            .forEach { key ->
                assertTrue("$key must be plural", HeapResidueCopyCatalog[key] is CopyEntry.Plural)
            }
    }

    @Test
    fun `catalog entries bind non blank distinct resources`() {
        val entries = HeapResidueCopyKey.entries.associateWith { HeapResidueCopyCatalog[it]!! }
        val textIds = entries.values.filterIsInstance<CopyEntry.Text>().map { it.resourceId }
        val pluralIds = entries.values.filterIsInstance<CopyEntry.Plural>().map { it.resourceId }
        val allIds = entries.values.map { entry ->
            when (entry) {
                is CopyEntry.Text -> entry.resourceId
                is CopyEntry.Plural -> entry.resourceId
            }
        }
        assertEquals(71, textIds.size)
        assertEquals(6, pluralIds.size)
        assertEquals(entries.size, allIds.toSet().size)
        assertTrue(textIds.none { it == 0 })
        assertTrue(pluralIds.none { it == 0 })
    }

    @Test
    fun `catalog reports no entry for null and unrelated key types`() {
        val catalog = AndroidCopyCatalog.from(HeapResidueCopyKey.entries.toSet()) { key ->
            HeapResidueCopyCatalog[key]!!
        }
        assertEquals(HeapResidueCopyCatalog.size, catalog.size)
        HeapResidueCopyKey.entries.forEach { key ->
            assertEquals(HeapResidueCopyCatalog[key], catalog[key])
        }
        assertNull(catalog[ForeignKey.FOREIGN])
    }

    @Test
    fun `card and feature use the heapresidue catalog`() {
        val source = listOf(
            "feature/heapresidue/ui/src/main/kotlin/com/eltavine/duckdetector/features/heapresidue/ui/card/HeapResidueDetectorCard.kt",
            "feature/heapresidue/ui/src/main/kotlin/com/eltavine/duckdetector/features/heapresidue/ui/HeapResidueDetectorFeature.kt",
        ).joinToString("\n") { path ->
            var candidate: java.io.File? = java.io.File(System.getProperty("user.dir") ?: ".").absoluteFile
            var source: String? = null
            val visited = mutableSetOf<java.io.File>()
            while (candidate != null && visited.add(candidate)) {
                val file = java.io.File(candidate, path)
                if (file.isFile) {
                    source = file.readText()
                    break
                }
                candidate = candidate.parentFile
            }
            source ?: error("Cannot locate $path")
        }
        assertFalse(source.contains("DetectorCopyScope"))
        assertFalse(source.contains("localizeDetectorCopy"))
        assertTrue(source.contains("copyCatalog = HeapResidueCopyCatalog"))
        assertFalse(Regex("""stringResource\s*\(""").containsMatchIn(source))
        assertFalse(source.contains("detector_copy_"))
        assertFalse(source.contains("R.string.heapresidue"))
    }
}

private enum class ForeignKey : CopyKey {
    FOREIGN,
}
