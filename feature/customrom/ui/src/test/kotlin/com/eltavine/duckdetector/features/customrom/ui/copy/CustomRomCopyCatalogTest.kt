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

package com.eltavine.duckdetector.features.customrom.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.customrom.presentation.copy.CustomRomCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CustomRomCopyCatalogTest {

    @Test
    fun catalogBindsExactlyTheCustomRomCopyKeysOnceEach() {
        assertEquals(143, CustomRomCopyKey.entries.size)
        assertEquals(CustomRomCopyKey.entries.toSet(), CustomRomCopyCatalog.keys)
        assertEquals(CustomRomCopyKey.entries.size, CustomRomCopyCatalog.size)
        assertFalse(CustomRomCopyCatalog.isEmpty())
    }

    @Test
    fun everyCustomRomCopyKeyResolvesToAnEntry() {
        CustomRomCopyKey.entries.forEach { key ->
            assertNotNull("No catalog entry for $key", CustomRomCopyCatalog[key])
        }
    }

    @Test
    fun onlyPluralKeysAreBoundToPluralResources() {
        val pluralKeys = CustomRomCopyKey.entries.filter { it.name.startsWith("PLURAL_") }
        assertEquals(11, pluralKeys.size)
        assertEquals(
            setOf(
                CustomRomCopyKey.PLURAL_VERDICT_MODIFICATIONS,
                CustomRomCopyKey.PLURAL_VERDICT_SYMBOL_TRACES,
                CustomRomCopyKey.PLURAL_METHOD_HITS,
                CustomRomCopyKey.PLURAL_METHOD_SIGNALS,
                CustomRomCopyKey.PLURAL_METHOD_PACKAGES,
                CustomRomCopyKey.PLURAL_METHOD_SERVICES,
                CustomRomCopyKey.PLURAL_METHOD_TRACES,
                CustomRomCopyKey.PLURAL_FINDING_HOLES,
                CustomRomCopyKey.PLURAL_FINDING_RESOURCE_MAP_DEVICES,
                CustomRomCopyKey.PLURAL_FINDING_RESOURCE_MAP_MAPPINGS,
                CustomRomCopyKey.PLURAL_FINDING_POLICY_HITS,
            ),
            pluralKeys.toSet(),
        )
        pluralKeys.forEach { key ->
            assertTrue("$key must be plural", CustomRomCopyCatalog[key] is CopyEntry.Plural)
        }
        CustomRomCopyKey.entries.filter { !it.name.startsWith("PLURAL_") }.forEach { key ->
            assertTrue("$key must be text", CustomRomCopyCatalog[key] is CopyEntry.Text)
        }
    }

    @Test
    fun catalogEntriesBindDistinctNonZeroResourceIds() {
        val entries = CustomRomCopyKey.entries.associateWith { CustomRomCopyCatalog[it]!! }
        val textIds = entries.values.filterIsInstance<CopyEntry.Text>().map { it.resourceId }
        val pluralIds = entries.values.filterIsInstance<CopyEntry.Plural>().map { it.resourceId }
        val allIds = textIds + pluralIds
        assertEquals(132, textIds.size)
        assertEquals(11, pluralIds.size)
        assertEquals(entries.size, allIds.toSet().size)
        assertTrue(textIds.none { it == 0 })
        assertTrue(pluralIds.none { it == 0 })
    }

    @Test
    fun catalogReportsNoEntryForNullAndUnrelatedKeys() {
        val restricted = AndroidCopyCatalog.from(CustomRomCopyKey.entries.toSet()) { key ->
            CustomRomCopyCatalog[key]!!
        }
        assertEquals(CustomRomCopyCatalog.size, restricted.size)
        CustomRomCopyKey.entries.forEach { key ->
            assertEquals(CustomRomCopyCatalog[key], restricted[key])
        }
        assertNull(restricted[ForeignKey.FOREIGN])
    }

    @Test
    fun featureBindsTheCatalogAndCardResolvesThroughItsOwnCopyScope() {
        val card = source("feature/customrom/ui/src/main/kotlin/com/eltavine/duckdetector/features/customrom/ui/card/CustomRomDetectorCard.kt")
        val feature = source("feature/customrom/ui/src/main/kotlin/com/eltavine/duckdetector/features/customrom/ui/CustomRomDetectorFeature.kt")
        assertFalse(card.contains("DetectorCopyScope"))
        assertFalse(card.contains("localizeDetectorCopy"))
        assertTrue(card.contains(".resolve()"))
        assertFalse(Regex("""stringResource\s*\(""").containsMatchIn(card))
        assertFalse(card.contains("detector_copy_"))
        assertFalse(card.contains("R.string.customrom"))
        assertTrue(feature.contains("copyCatalog = CustomRomCopyCatalog"))
        assertTrue(feature.contains("CardDetectorFeature("))
        assertTrue(feature.contains("CustomRomDetectorCard(model = model)"))
        assertFalse(feature.contains("R.string.customrom"))
    }

    private fun source(relativePath: String): String {
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val file = File(candidate, relativePath)
            if (file.isFile) return file.readText()
            candidate = candidate.parentFile
        }
        error("Cannot locate $relativePath")
    }

    private enum class ForeignKey : CopyKey {
        FOREIGN,
    }
}
