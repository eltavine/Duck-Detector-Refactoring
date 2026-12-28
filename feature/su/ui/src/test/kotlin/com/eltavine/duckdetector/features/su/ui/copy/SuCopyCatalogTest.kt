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

package com.eltavine.duckdetector.features.su.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SuCopyCatalogTest {

    @Test
    fun `catalog binds exactly the su copy keys once each`() {
        assertEquals(82, SuCopyKey.entries.size)
        assertEquals(SuCopyKey.entries.toSet(), SuCopyCatalog.keys)
        assertEquals(SuCopyKey.entries.size, SuCopyCatalog.size)
        assertFalse(SuCopyCatalog.isEmpty())
    }

    @Test
    fun `every su copy key resolves to an entry`() {
        SuCopyKey.entries.forEach { key ->
            assertNotNull("No catalog entry for $key", SuCopyCatalog[key])
        }
    }

    @Test
    fun `only the unobserved paths detail is a plural resource`() {
        val plurals = SuCopyKey.entries.filter { SuCopyCatalog[it] is CopyEntry.Plural }

        assertEquals(listOf(SuCopyKey.METHOD_DETAIL_UNOBSERVED_PATHS), plurals)
    }

    @Test
    fun `catalog entries bind non blank distinct resources`() {
        val entries = SuCopyKey.entries.associateWith { SuCopyCatalog[it]!! }
        val textIds = entries.values.filterIsInstance<CopyEntry.Text>().map { it.resourceId }
        val pluralIds = entries.values.filterIsInstance<CopyEntry.Plural>().map { it.resourceId }
        val allIds = entries.values.map { entry ->
            when (entry) {
                is CopyEntry.Text -> entry.resourceId
                is CopyEntry.Plural -> entry.resourceId
            }
        }

        assertEquals(81, textIds.size)
        assertEquals(1, pluralIds.size)
        assertEquals(entries.size, allIds.toSet().size)
        assertTrue(textIds.none { it == 0 })
        assertTrue(pluralIds.none { it == 0 })
    }

    @Test
    fun `catalog reports no entry for null and unrelated key types`() {
        val catalog = AndroidCopyCatalog.from(SuCopyKey.entries.toSet()) { key ->
            SuCopyCatalog[key]!!
        }

        assertEquals(SuCopyCatalog.size, catalog.size)
        SuCopyKey.entries.forEach { key ->
            assertEquals(SuCopyCatalog[key], catalog[key])
        }
        assertNull(catalog[ForeignKey.FOREIGN])
    }
}

private enum class ForeignKey : com.eltavine.duckdetector.core.copy.CopyKey {
    FOREIGN,
}
