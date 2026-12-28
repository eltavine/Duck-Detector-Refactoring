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

package com.eltavine.duckdetector.features.dangerousapps.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class DangerousAppsCopyCatalogTest {

    @Test
    fun `catalog binds exactly the dangerousapps copy keys once each`() {
        assertEquals(164, DangerousAppsCopyKey.entries.size)
        assertEquals(DangerousAppsCopyKey.entries.toSet(), DangerousAppsCopyCatalog.keys)
        assertEquals(DangerousAppsCopyKey.entries.size, DangerousAppsCopyCatalog.size)
        assertFalse(DangerousAppsCopyCatalog.isEmpty())
    }

    @Test
    fun `every dangerousapps copy key resolves to an entry`() {
        DangerousAppsCopyKey.entries.forEach { key ->
            assertNotNull("No catalog entry for $key", DangerousAppsCopyCatalog[key])
        }
    }

    @Test
    fun `only counted summaries and quantities are plural resources`() {
        val plurals = DangerousAppsCopyKey.entries
            .filter { DangerousAppsCopyCatalog[it] is CopyEntry.Plural }
            .toSet()
        assertEquals(
            setOf(
                DangerousAppsCopyKey.SUBTITLE_TARGETS,
                DangerousAppsCopyKey.VERDICT_RISKY_PACKAGES,
                DangerousAppsCopyKey.SUMMARY_HIDDEN,
                DangerousAppsCopyKey.SUMMARY_CATALOG_MATCH,
                DangerousAppsCopyKey.SUMMARY_CATEGORY_COUNT,
                DangerousAppsCopyKey.SUMMARY_CATALOG_MATCH_LOW_PM,
                DangerousAppsCopyKey.SUMMARY_LOW_PM_INVENTORY,
                DangerousAppsCopyKey.SUMMARY_HISTORY_MATCHED,
                DangerousAppsCopyKey.HEADER_RUNTIME_SIGNALS,
                DangerousAppsCopyKey.CONTEXT_INVENTORY_PACKAGES,
                DangerousAppsCopyKey.METHOD_HITS,
                DangerousAppsCopyKey.HISTORY_AVAILABLE_SEQUENCE,
                DangerousAppsCopyKey.HISTORY_AVAILABLE_NO_SEQUENCE,
            ),
            plurals,
        )
    }

    @Test
    fun `catalog entries bind non blank distinct resources`() {
        val entries = DangerousAppsCopyKey.entries.associateWith { DangerousAppsCopyCatalog[it]!! }
        val textIds = entries.values.filterIsInstance<CopyEntry.Text>().map { it.resourceId }
        val pluralIds = entries.values.filterIsInstance<CopyEntry.Plural>().map { it.resourceId }
        val allIds = entries.values.map { entry ->
            when (entry) {
                is CopyEntry.Text -> entry.resourceId
                is CopyEntry.Plural -> entry.resourceId
            }
        }
        assertEquals(151, textIds.size)
        assertEquals(13, pluralIds.size)
        assertEquals(entries.size, allIds.toSet().size)
        assertTrue(textIds.none { it == 0 })
        assertTrue(pluralIds.none { it == 0 })
    }

    @Test
    fun `catalog reports no entry for null and unrelated key types`() {
        val catalog = AndroidCopyCatalog.from(DangerousAppsCopyKey.entries.toSet()) { key ->
            DangerousAppsCopyCatalog[key]!!
        }
        assertEquals(DangerousAppsCopyCatalog.size, catalog.size)
        DangerousAppsCopyKey.entries.forEach { key ->
            assertEquals(DangerousAppsCopyCatalog[key], catalog[key])
        }
        assertNull(catalog[ForeignKey.FOREIGN])
    }

    @Test
    fun `card and feature resolve every dangerousapps surface from the own catalog`() {
        val root = repoRoot()
        val feature = read(root, "feature/dangerousapps/ui/src/main/kotlin/com/eltavine/duckdetector/features/dangerousapps/ui/DangerousAppsDetectorFeature.kt")
        val cardDir = "feature/dangerousapps/ui/src/main/kotlin/com/eltavine/duckdetector/features/dangerousapps/ui"
        val uiSources = File(root, cardDir).walkTopDown()
            .filter { it.isFile && it.extension == "kt" && it.name != "DangerousAppsCopyCatalog.kt" }
            .toList()
        assertTrue(uiSources.isNotEmpty())
        val cardSource = read(root, "$cardDir/card/DangerousAppsDetectorCard.kt")
        assertFalse("Card must not install the legacy detector copy scope", cardSource.contains("DetectorCopyScope"))
        assertTrue(cardSource.contains("copy.title.resolve()"))
        assertTrue(feature.contains("copyCatalog = DangerousAppsCopyCatalog"))
        val source = uiSources.joinToString("\n") { it.readText() }
        assertFalse("UI must not resolve copy through stringResource", Regex("""stringResource\s*\(""").containsMatchIn(source))
        assertFalse("UI must not read legacy feature resources directly", source.contains("R.string.dangerousapps_"))
        assertFalse("UI must not read legacy plural resources directly", source.contains("R.plurals.dangerousapps_"))
        assertFalse("UI must not reference shared detector_copy resources", source.contains("detector_copy_"))
        assertFalse("UI must not call the legacy localization helper", source.contains("localizeDetectorCopy"))
        assertFalse("UI must not reference the new resource names directly", source.contains("dangerousapps_copy_"))
    }

    private fun read(root: File, relative: String): String = File(root, relative).readText()

    private fun repoRoot(): File {
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            if (File(candidate, "feature/dangerousapps/ui/src/main/kotlin").isDirectory) return candidate
            candidate = candidate.parentFile
        }
        error("Cannot locate repository root from user.dir=${System.getProperty("user.dir")}")
    }
}

private enum class ForeignKey : CopyKey {
    FOREIGN,
}
