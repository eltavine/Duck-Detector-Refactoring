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

package com.eltavine.duckdetector.features.networkrisk.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkRiskCopyCatalogTest {

    @Test
    fun `catalog binds every Network Risk copy key exactly once`() {
        assertEquals(NetworkRiskCopyKey.entries.toSet(), NetworkRiskCopyCatalog.keys)
        assertEquals(NetworkRiskCopyKey.entries.size, NetworkRiskCopyCatalog.size)
        assertEquals(103, NetworkRiskCopyCatalog.size)
    }

    @Test
    fun `plural copy keys are bound to plural resources and the rest to string resources`() {
        NetworkRiskCopyKey.entries.forEach { key ->
            val entry = NetworkRiskCopyCatalog[key]
            assertNotNull("Missing copy binding for $key", entry)
            if (key in PLURAL_KEYS) {
                assertTrue("$key must bind to a plural resource", entry is CopyEntry.Plural)
            } else {
                assertTrue("$key must bind to a string resource", entry is CopyEntry.Text)
            }
        }
    }

    @Test
    fun `string and plural bindings do not reuse a resource id across kinds`() {
        val stringIds = NetworkRiskCopyKey.entries.mapNotNull { key ->
            (NetworkRiskCopyCatalog[key] as? CopyEntry.Text)?.resourceId
        }
        val pluralIds = NetworkRiskCopyKey.entries.mapNotNull { key ->
            (NetworkRiskCopyCatalog[key] as? CopyEntry.Plural)?.resourceId
        }

        assertEquals(98, stringIds.size)
        assertEquals(5, pluralIds.size)
        assertEquals(stringIds.size, stringIds.toSet().size)
        assertEquals(pluralIds.size, pluralIds.toSet().size)
    }

    private companion object {
        val PLURAL_KEYS = setOf(
            NetworkRiskCopyKey.EXCLUSION_COUNT,
            NetworkRiskCopyKey.ROUTE_SUMMARY,
            NetworkRiskCopyKey.CLIENT_PACKAGE_MATCH_COUNT,
            NetworkRiskCopyKey.VISIBLE_NETWORKS_VALUE,
            NetworkRiskCopyKey.SAMPLE_CONSISTENCY_DETAIL,
        )
    }
}
