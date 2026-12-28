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

package com.eltavine.duckdetector.features.systemproperties.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SystemPropertiesCopyCatalogTest {

    @Test
    fun `catalog binds exactly the systemproperties copy keys once each`() {
        assertEquals(244, SystemPropertiesCopyKey.entries.size)
        assertEquals(SystemPropertiesCopyKey.entries.toSet(), SystemPropertiesCopyCatalog.keys)
        assertEquals(SystemPropertiesCopyKey.entries.size, SystemPropertiesCopyCatalog.size)
        assertFalse(SystemPropertiesCopyCatalog.isEmpty())
    }

    @Test
    fun `every systemproperties copy key resolves to an entry`() {
        SystemPropertiesCopyKey.entries.forEach { key ->
            assertNotNull("No catalog entry for $key", SystemPropertiesCopyCatalog[key])
        }
    }

    @Test
    fun `only counted summaries and quantities are plural resources`() {
        val plurals = SystemPropertiesCopyKey.entries
            .filter { SystemPropertiesCopyCatalog[it] is CopyEntry.Plural }
            .toSet()
        assertEquals(
            setOf(
                SystemPropertiesCopyKey.SUBTITLE_HOLES,
                SystemPropertiesCopyKey.VERDICT_DANGER,
                SystemPropertiesCopyKey.VERDICT_WARNING,
                SystemPropertiesCopyKey.METHOD_HITS,
                SystemPropertiesCopyKey.METHOD_FALLBACK,
                SystemPropertiesCopyKey.METHOD_DANGER,
                SystemPropertiesCopyKey.METHOD_WARNING,
                SystemPropertiesCopyKey.METHOD_MISMATCH,
                SystemPropertiesCopyKey.METHOD_HOLE,
                SystemPropertiesCopyKey.METHOD_PROP_AREA_SCANNED,
                SystemPropertiesCopyKey.METHOD_CATALOG_DETAIL,
                SystemPropertiesCopyKey.METHOD_MAPPED_DETAIL,
                SystemPropertiesCopyKey.PROP_AREA_VALUE_HOLES,
            ),
            plurals,
        )
    }

    @Test
    fun `catalog entries bind non blank distinct resources`() {
        val entries = SystemPropertiesCopyKey.entries.associateWith { SystemPropertiesCopyCatalog[it]!! }
        val textIds = entries.values.filterIsInstance<CopyEntry.Text>().map { it.resourceId }
        val pluralIds = entries.values.filterIsInstance<CopyEntry.Plural>().map { it.resourceId }
        val allIds = entries.values.map { entry ->
            when (entry) {
                is CopyEntry.Text -> entry.resourceId
                is CopyEntry.Plural -> entry.resourceId
            }
        }
        assertEquals(231, textIds.size)
        assertEquals(13, pluralIds.size)
        assertEquals(entries.size, allIds.toSet().size)
        assertTrue(textIds.none { it == 0 })
        assertTrue(pluralIds.none { it == 0 })
    }

    @Test
    fun `catalog reports no entry for null and unrelated key types`() {
        val catalog = AndroidCopyCatalog.from(SystemPropertiesCopyKey.entries.toSet()) { key ->
            SystemPropertiesCopyCatalog[key]!!
        }
        assertEquals(SystemPropertiesCopyCatalog.size, catalog.size)
        SystemPropertiesCopyKey.entries.forEach { key ->
            assertEquals(SystemPropertiesCopyCatalog[key], catalog[key])
        }
        assertNull(catalog[ForeignKey.FOREIGN])
    }

    @Test
    fun `card and feature resolve every systemproperties surface from the own catalog`() {
        val root = repoRoot()
        val feature = read(root, "feature/systemproperties/ui/src/main/kotlin/com/eltavine/duckdetector/features/systemproperties/ui/SystemPropertiesDetectorFeature.kt")
        val uiDir = "feature/systemproperties/ui/src/main/kotlin/com/eltavine/duckdetector/features/systemproperties/ui"
        val uiSources = File(root, uiDir).walkTopDown()
            .filter { it.isFile && it.extension == "kt" && it.name != "SystemPropertiesCopyCatalog.kt" }
            .toList()
        assertTrue(uiSources.isNotEmpty())
        val cardSource = read(root, "$uiDir/card/SystemPropertiesDetectorCard.kt")
        assertFalse("Card must not install the legacy detector copy scope", cardSource.contains("DetectorCopyScope"))
        assertTrue(cardSource.contains("copy.title.resolve()"))
        assertTrue(feature.contains("copyCatalog = SystemPropertiesCopyCatalog"))
        val source = uiSources.joinToString("\n") { it.readText() }
        assertFalse("UI must not resolve copy through stringResource", Regex("""stringResource\s*\(""").containsMatchIn(source))
        assertFalse("UI must not read legacy feature resources directly", source.contains("R.string.systemproperties_"))
        assertFalse("UI must not read legacy plural resources directly", source.contains("R.plurals.systemproperties_"))
        assertFalse("UI must not reference shared detector_copy resources", source.contains("detector_copy_"))
        assertFalse("UI must not reference the new resource names directly", source.contains("systemproperties_copy_"))
        assertFalse("UI must not use the legacy localization helper", source.contains("localizeDetectorCopy"))
    }

    private fun read(root: File, relative: String): String = File(root, relative).readText()

    private fun repoRoot(): File {
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            if (File(candidate, "feature/systemproperties/ui/src/main/kotlin").isDirectory) return candidate
            candidate = candidate.parentFile
        }
        error("Cannot locate repository root from user.dir=${System.getProperty("user.dir")}")
    }
}

private enum class ForeignKey : CopyKey {
    FOREIGN,
}
