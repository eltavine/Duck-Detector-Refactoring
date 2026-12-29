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

package com.eltavine.duckdetector.features.deviceinfo.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.deviceinfo.presentation.copy.DeviceInfoCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceInfoCopyCatalogTest {

    @Test
    fun `catalog binds exactly the Device Info copy keys once each`() {
        assertEquals(52, DeviceInfoCopyKey.entries.size)
        assertEquals(DeviceInfoCopyKey.entries.toSet(), DeviceInfoCopyCatalog.keys)
        assertEquals(DeviceInfoCopyKey.entries.size, DeviceInfoCopyCatalog.size)
        assertFalse(DeviceInfoCopyCatalog.isEmpty())
    }

    @Test
    fun `every Device Info copy key resolves to a non null entry`() {
        DeviceInfoCopyKey.entries.forEach { key ->
            assertNotNull("No catalog entry for $key", DeviceInfoCopyCatalog[key])
        }
    }

    @Test
    fun `only the ready subtitle is a plural resource`() {
        val plurals = DeviceInfoCopyKey.entries.filter { DeviceInfoCopyCatalog[it] is CopyEntry.Plural }

        assertEquals(listOf(DeviceInfoCopyKey.SUBTITLE_READY), plurals)
    }

    @Test
    fun `catalog entries bind distinct non zero resources`() {
        val entries = DeviceInfoCopyKey.entries.associateWith { DeviceInfoCopyCatalog[it]!! }
        val textIds = entries.values.filterIsInstance<CopyEntry.Text>().map { it.resourceId }
        val pluralIds = entries.values.filterIsInstance<CopyEntry.Plural>().map { it.resourceId }
        val allIds = entries.values.map { entry ->
            when (entry) {
                is CopyEntry.Text -> entry.resourceId
                is CopyEntry.Plural -> entry.resourceId
            }
        }

        assertEquals(51, textIds.size)
        assertEquals(1, pluralIds.size)
        assertEquals(entries.size, allIds.toSet().size)
        assertTrue(textIds.none { it == 0 })
        assertTrue(pluralIds.none { it == 0 })
    }

    @Test
    fun `catalog reports no entry for an unrelated key type`() {
        val catalog = AndroidCopyCatalog.from(DeviceInfoCopyKey.entries.toSet()) { key ->
            DeviceInfoCopyCatalog[key]!!
        }

        assertEquals(DeviceInfoCopyCatalog.size, catalog.size)
        DeviceInfoCopyKey.entries.forEach { key ->
            assertEquals(DeviceInfoCopyCatalog[key], catalog[key])
        }
        assertNull(catalog[ForeignKey.FOREIGN])
    }
}

private enum class ForeignKey : CopyKey {
    FOREIGN,
}
