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

package com.eltavine.duckdetector.features.tee.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.tee.domain.copy.TeeAnomalyCountCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCardCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCheckValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCryptoCheckCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCollapsedCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeEvidenceSectionCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeFindingCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeHeaderValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeIndicatorCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeNetworkCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeNetworkPluralCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeePluralCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeReportCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeRowCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSecondaryCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSkipDetailCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTrustCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTrustSummaryCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValueCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeValuePluralCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.TeeUiCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TeeCopyCatalogTest {

    private val allKeys: List<TeeCopyKey> = listOf(
        TeeCardCopyKey.entries,
        TeeHeaderValueCopyKey.entries,
        TeeEvidenceSectionCopyKey.entries,
        TeeFindingCopyKey.entries,
        TeeReportCopyKey.entries,
        TeeCollapsedCopyKey.entries,
        TeeAnomalyCountCopyKey.entries,
        TeeTrustSummaryCopyKey.entries,
        TeeTrustCopyKey.entries,
        TeeNetworkCopyKey.entries,
        TeeNetworkPluralCopyKey.entries,
        TeeRowCopyKey.entries,
        TeeIndicatorCopyKey.entries,
        TeeValueCopyKey.entries,
        TeeValuePluralCopyKey.entries,
        TeeCheckValueCopyKey.entries,
        TeeCryptoCheckCopyKey.entries,
        TeeSkipDetailCopyKey.entries,
        TeeSecondaryCopyKey.entries,
    ).flatten()

    @Test
    fun `catalog binds every tee key exactly once`() {
        assertEquals("TEE-A/B/C plus typed skipped-detail and runtime producer keys is 645 bindings", 645, allKeys.size)
        assertEquals("key enums must not share names", allKeys.size, allKeys.toSet().size)
        val catalogKeys = TeeCopyCatalog.keys.map { (it as TeeUiCopyKey).key }
        assertEquals(allKeys.toSet(), catalogKeys.toSet())
        assertEquals(allKeys.size, TeeCopyCatalog.size)
    }

    @Test
    fun `every key has a distinct feature resource name and matching entry type`() {
        val names = allKeys.map { TeeUiCopyKey(it).resourceName }
        assertEquals("resource names must be unique", names.size, names.toSet().size)
        assertTrue(names.all { it.startsWith("tee_") })
        allKeys.forEach { key ->
            val uiKey = TeeUiCopyKey(key)
            val entry = requireNotNull(TeeCopyCatalog[uiKey]) { "unbound $key" }
            if (key is TeePluralCopyKey) {
                assertTrue("$key must bind a plural", entry is CopyEntry.Plural)
                assertTrue("$key must flag plural", uiKey.isPlural)
                assertTrue("$key resource id", (entry as CopyEntry.Plural).resourceId != 0)
            } else {
                assertTrue("$key must bind a string", entry is CopyEntry.Text)
                assertFalse("$key must not flag plural", uiKey.isPlural)
                assertTrue("$key resource id", (entry as CopyEntry.Text).resourceId != 0)
            }
        }
        assertEquals(
            setOf(
                "tee_copy_tampered",
                "tee_copy_suspicious",
                "tee_copy_revocation_revoked",
                "tee_copy_val_crl_revoked_count",
                "tee_copy_val_package_count",
                "tee_copy_val_signer_digest_count",
            ),
            allKeys.filterIsInstance<TeePluralCopyKey>()
                .map { TeeUiCopyKey(it).resourceName }.toSet(),
        )
    }

    @Test
    fun `surface key enums all contribute and special resource names stay stable`() {
        listOf(
            TeeCardCopyKey.entries,
            TeeHeaderValueCopyKey.entries,
            TeeEvidenceSectionCopyKey.entries,
            TeeFindingCopyKey.entries,
            TeeReportCopyKey.entries,
            TeeCollapsedCopyKey.entries,
            TeeAnomalyCountCopyKey.entries,
            TeeTrustSummaryCopyKey.entries,
            TeeTrustCopyKey.entries,
            TeeNetworkCopyKey.entries,
            TeeNetworkPluralCopyKey.entries,
            TeeRowCopyKey.entries,
            TeeIndicatorCopyKey.entries,
            TeeValueCopyKey.entries,
            TeeValuePluralCopyKey.entries,
            TeeCheckValueCopyKey.entries,
            TeeCryptoCheckCopyKey.entries,
            TeeSkipDetailCopyKey.entries,
            TeeSecondaryCopyKey.entries,
        ).forEach { entries -> assertTrue(entries.isNotEmpty()) }
        assertEquals("tee_footer_action_count", TeeUiCopyKey(TeeCardCopyKey.ACTION_WITH_COUNTER).resourceName)
        assertEquals("tee_certificate_chain_title", TeeUiCopyKey(TeeCardCopyKey.FACT_CERTIFICATE_CHAIN).resourceName)
        assertEquals("tee_copy_card_title", TeeUiCopyKey(TeeCardCopyKey.CARD_TITLE).resourceName)
        assertEquals("tee_copy_grant_self_key", TeeUiCopyKey(TeeFindingCopyKey.GRANT_SELF_KEY).resourceName)
    }
}
