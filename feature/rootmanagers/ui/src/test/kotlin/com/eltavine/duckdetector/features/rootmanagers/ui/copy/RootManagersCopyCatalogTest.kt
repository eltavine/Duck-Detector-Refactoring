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

package com.eltavine.duckdetector.features.rootmanagers.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class RootManagersCopyCatalogTest {

    @Test
    fun `catalog binds exactly every rootmanagers copy key once`() {
        assertEquals(107, RootManagersCopyKey.entries.size)
        assertEquals(RootManagersCopyKey.entries.toSet(), RootManagersCopyCatalog.keys)
        assertEquals(RootManagersCopyKey.entries.size, RootManagersCopyCatalog.size)
        assertFalse(RootManagersCopyCatalog.isEmpty())
    }

    @Test
    fun `every rootmanagers copy key resolves to an entry`() {
        RootManagersCopyKey.entries.forEach { key ->
            assertNotNull("No catalog entry for $key", RootManagersCopyCatalog[key])
        }
    }

    @Test
    fun `all rootmanagers entries bind distinct text resources and no partial plurals`() {
        val entries = RootManagersCopyKey.entries.associateWith { RootManagersCopyCatalog[it]!! }
        val textIds = entries.values.filterIsInstance<CopyEntry.Text>().map { it.resourceId }
        val pluralIds = entries.values.filterIsInstance<CopyEntry.Plural>().map { it.resourceId }
        assertEquals(entries.size, textIds.size)
        assertEquals(107, textIds.size)
        assertTrue(pluralIds.isEmpty())
        assertEquals(entries.size, textIds.toSet().size)
        assertTrue(textIds.none { it == 0 })
    }

    @Test
    fun `catalog reports no entry for null and unrelated key types`() {
        val catalog = AndroidCopyCatalog.from(RootManagersCopyKey.entries.toSet()) { key ->
            RootManagersCopyCatalog[key]!!
        }
        assertEquals(RootManagersCopyCatalog.size, catalog.size)
        RootManagersCopyKey.entries.forEach { key ->
            assertEquals(RootManagersCopyCatalog[key], catalog[key])
        }
        assertNull(catalog[ForeignKey.FOREIGN])
    }

    @Test
    fun `card resolves only typed copy and exposes the resolved scope`() {
        val card = repositoryFile(
            "feature/rootmanagers/ui/src/main/kotlin/com/eltavine/duckdetector/" +
                "features/rootmanagers/ui/card/RootManagersDetectorCard.kt",
        ).readText()
        assertTrue(card.contains("LocalDetectorCopyScope provides DetectorCopyScope.Resolved"))
        assertTrue(card.contains("val copy = model.cardCopy"))
        listOf("title", "subtitle", "verdict", "summary").forEach { field ->
            assertTrue("card must resolve copy.$field", card.contains("copy.$field.resolve()"))
        }
        assertFalse(card.contains("detector_copy_"))
        assertFalse(
            Regex("""\bmodel\.(title|subtitle|verdict|summary|entryRows|profileRows|scanRows|headerFacts|impactRows|methodRows)\b""")
                .containsMatchIn(card),
        )
        val resourceReads = Regex("""stringResource\s*\(\s*([^)\n]+?)\s*\)""")
            .findAll(card)
            .map { it.groupValues[1] }
            .toList()
        assertEquals(
            listOf(
                "R.string.root_managers_diagnostic_clipboard_label",
                "CoreUiR.string.tee_diagnostic_copied_toast",
            ),
            resourceReads,
        )
    }

    @Test
    fun `feature wires the rootmanagers catalog into its card detector`() {
        val feature = repositoryFile(
            "feature/rootmanagers/ui/src/main/kotlin/com/eltavine/duckdetector/" +
                "features/rootmanagers/ui/RootManagersDetectorFeature.kt",
        ).readText()
        assertTrue(feature.contains("copyCatalog = RootManagersCopyCatalog"))
        assertTrue(feature.contains("DetectorFeature"))
        assertFalse(feature.contains("detector_copy_"))
    }

    private fun repositoryFile(path: String): File {
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val file = File(candidate, path)
            if (file.isFile) return file
            candidate = candidate.parentFile
        }
        error("Cannot locate $path from user.dir=${System.getProperty("user.dir")}")
    }
}

private enum class ForeignKey : CopyKey {
    FOREIGN,
}
