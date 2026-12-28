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

package com.eltavine.duckdetector.features.selinux.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxAvcCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCommonCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxDiagnosticCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxHeadlineCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxImpactCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxRowsCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxSectionCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxSidtabCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTimingCopyKey
import com.eltavine.duckdetector.features.selinux.presentation.copy.SelinuxUiCopyKey
import com.eltavine.duckdetector.features.selinux.ui.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Verifies the SELinux feature binds every typed copy key to exactly one owned resource. */
class SelinuxCopyCatalogTest {

    private val allKeys: List<SelinuxCopyKey> =
        SelinuxAvcCopyKey.entries + SelinuxCommonCopyKey.entries + SelinuxDiagnosticCopyKey.entries +
            SelinuxHeadlineCopyKey.entries + SelinuxImpactCopyKey.entries + SelinuxRowsCopyKey.entries +
            SelinuxSectionCopyKey.entries + SelinuxSidtabCopyKey.entries + SelinuxTimingCopyKey.entries

    @Test fun catalogBindsEveryEnumKeyOneToOne() {
        assertEquals(681, allKeys.size)
        val missing = allKeys.map { SelinuxUiCopyKey(it) }.filter { SelinuxCopyCatalog[it] == null }
        assertEquals("missing $missing (enum=${allKeys.size})", allKeys.size, SelinuxCopyCatalog.size)
        assertEquals(
            allKeys.map { SelinuxUiCopyKey(it) }.toSet(),
            SelinuxCopyCatalog.keys,
        )
        allKeys.forEach { key ->
            assertNotNull("unbound ${(key as Enum<*>).name}", SelinuxCopyCatalog[SelinuxUiCopyKey(key)])
        }
    }

    @Test fun pluralEntryIsOnlyTheExplicitHitCountKey() {
        allKeys.forEach { key ->
            val entry = SelinuxCopyCatalog[SelinuxUiCopyKey(key)]
            if (key == SelinuxRowsCopyKey.AUDIT_HIT_COUNT) {
                assertTrue("$key must be a plural entry", entry is CopyEntry.Plural)
            } else {
                assertTrue("$key must be a text entry", entry is CopyEntry.Text)
            }
        }
    }

    @Test fun eachKeyBindsItsOwnFeatureOwnedResourceId() {
        val ids = mutableSetOf<Int>()
        allKeys.forEach { key ->
            val canonicalKey = SelinuxUiCopyKey(key)
            val entry = SelinuxCopyCatalog[canonicalKey]
            val resourceId = when (entry) {
                is CopyEntry.Text -> entry.resourceId
                is CopyEntry.Plural -> entry.resourceId
                else -> throw AssertionError("missing copy entry for $canonicalKey")
            }
            assertTrue("zero resource id for $canonicalKey", resourceId != 0)
            assertTrue("duplicate resource id $resourceId for $canonicalKey", ids.add(resourceId))
            assertEquals("wrong resource for $canonicalKey", expectedResourceId(key), resourceId)
        }
        assertEquals(allKeys.size, ids.size)
    }

    @Test fun foreignOrUnrelatedKeysAreNotBound() {
        assertNull(SelinuxCopyCatalog[ForeignKey])
        assertNull(SelinuxCopyCatalog[SelinuxUiCopyKey(ForeignSelinuxKey.FOREIGN)])
    }

    @Test fun sectionResourcesLiveInOwnCopyNamespaceOnly() {
        SelinuxSectionCopyKey.entries.forEach { key ->
            val resourceId = (SelinuxCopyCatalog[SelinuxUiCopyKey(key)] as CopyEntry.Text).resourceId
            assertEquals(expectedResourceId(key), resourceId)
        }
    }

    @Test fun oneKeyMapsToOneResourceIdentifier() {
        val ids = allKeys.map { expectedResourceId(it) }
        assertEquals(ids.size, ids.toSet().size)
        assertEquals(SelinuxCopyCatalog.size, SelinuxCopyCatalog.keys.size)
    }

    private data object ForeignKey : CopyKey

    private enum class ForeignSelinuxKey : SelinuxCopyKey { FOREIGN }
}
