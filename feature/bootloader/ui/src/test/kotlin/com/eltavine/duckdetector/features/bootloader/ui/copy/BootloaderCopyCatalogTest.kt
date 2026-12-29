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

package com.eltavine.duckdetector.features.bootloader.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BootloaderCopyCatalogTest {

    @Test
    fun `catalog binds every Bootloader copy key exactly once`() {
        assertEquals(BootloaderCopyKey.entries.toSet(), BootloaderCopyCatalog.keys)
        assertEquals(BootloaderCopyKey.entries.size, BootloaderCopyCatalog.size)
    }

    @Test
    fun `plural copy keys are bound to plural resources and the rest to string resources`() {
        val pluralKeys = setOf(
            BootloaderCopyKey.VERDICT_CRITICAL,
            BootloaderCopyKey.VERDICT_DRM_REVIEW,
            BootloaderCopyKey.VERDICT_BOOT_REVIEW,
        )

        BootloaderCopyKey.entries.forEach { key ->
            val entry = BootloaderCopyCatalog[key]
            assertNotNull("Missing copy binding for $key", entry)
            if (key in pluralKeys) {
                assertTrue("$key must bind to a plural resource", entry is CopyEntry.Plural)
            } else {
                assertTrue("$key must bind to a string resource", entry is CopyEntry.Text)
            }
        }
    }

    @Test
    fun `string and plural bindings do not reuse a resource id across kinds`() {
        val stringIds = BootloaderCopyKey.entries.mapNotNull { key ->
            (BootloaderCopyCatalog[key] as? CopyEntry.Text)?.resourceId
        }
        val pluralIds = BootloaderCopyKey.entries.mapNotNull { key ->
            (BootloaderCopyCatalog[key] as? CopyEntry.Plural)?.resourceId
        }

        assertEquals(stringIds.size, stringIds.toSet().size)
        assertEquals(pluralIds.size, pluralIds.toSet().size)
    }
}
