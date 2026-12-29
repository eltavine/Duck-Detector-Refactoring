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

import com.eltavine.duckdetector.features.dangerousapps.presentation.copy.DangerousAppsCopyKey
import com.eltavine.duckdetector.features.dangerousapps.ui.copy.DangerousAppsCopyResourceFixture.PREFIX
import com.eltavine.duckdetector.features.dangerousapps.ui.copy.DangerousAppsCopyResourceFixture.carriedTranslationKeys
import com.eltavine.duckdetector.features.dangerousapps.ui.copy.DangerousAppsCopyResourceFixture.legacyKeys
import com.eltavine.duckdetector.features.dangerousapps.ui.copy.DangerousAppsCopyResourceFixture.load
import com.eltavine.duckdetector.features.dangerousapps.ui.copy.DangerousAppsCopyResourceFixture.otherLocales
import com.eltavine.duckdetector.features.dangerousapps.ui.copy.DangerousAppsCopyResourceFixture.resourceName
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DangerousAppsCopyResourceParityTest {

    private val defaultResources = load("values")
    private val zhResources = load("values-zh-rCN")

    @Test
    fun `default english contains every dangerousapps string and plural with no stale keys`() {
        val expectedStrings = DangerousAppsCopyKey.entries
            .filter { it !in PLURAL_ARGS }
            .map(::resourceName)
            .toSet()
        val expectedPlurals = DangerousAppsCopyKey.entries
            .filter { it in PLURAL_ARGS }
            .map(::resourceName)
            .toSet()
        assertEquals(269, expectedStrings.size)
        assertEquals(13, expectedPlurals.size)
        assertEquals(expectedStrings, defaultResources.strings.keys.filter { it.startsWith(PREFIX) }.toSet())
        assertEquals(expectedPlurals, defaultResources.plurals.keys)
        assertEquals(legacyKeys, defaultResources.strings.keys.filterNot { it.startsWith(PREFIX) }.toSet())
    }

    @Test
    fun `zh rCN defines exactly the same dangerousapps copy keys as default english`() {
        assertEquals(defaultResources.strings.keys, zhResources.strings.keys)
        assertEquals(defaultResources.plurals.keys, zhResources.plurals.keys)
        assertEquals(269, zhResources.strings.keys.count { it.startsWith(PREFIX) })
        assertEquals(13, zhResources.plurals.size)
        zhResources.strings.forEach { (name, text) ->
            assertTrue("zh-rCN:$name must not be blank", text.isNotBlank())
        }
        defaultResources.strings.forEach { (name, text) ->
            assertTrue("default:$name must not be blank", text.isNotBlank())
        }
    }

    @Test
    fun `every string has the exact sequential placeholders its mapper supplies`() {
        val placeholderNames = mutableSetOf<String>()
        listOf("default" to defaultResources, "zh-rCN" to zhResources).forEach { (locale, resources) ->
            resources.strings.filterKeys { it.startsWith(PREFIX) }.forEach { (name, text) ->
                val expectedArgs = STRING_ARGS.entries.firstOrNull { resourceName(it.key) == name }?.value ?: 0
                if (expectedArgs > 0) placeholderNames += name
                assertPlaceholders("$locale:$name", text, expectedArgs)
            }
        }
        assertEquals(
            STRING_ARGS.keys.map(::resourceName).toSet(),
            placeholderNames,
        )
    }

    @Test
    fun `all counted plurals define valid quantities with sequential placeholders`() {
        assertEquals(13, PLURAL_ARGS.size)
        assertEquals(PLURAL_ARGS.keys, DangerousAppsCopyKey.entries.filter { it in PLURAL_ARGS }.toSet())
        PLURAL_ARGS.forEach { (key, totalArgs) ->
            val name = resourceName(key)
            val english = defaultResources.plurals.getValue(name)
            assertEquals("$name quantities", setOf("one", "other"), english.items.keys)
            english.items.forEach { (quantity, text) ->
                assertPlaceholders("$name[$quantity]", text, totalArgs)
            }
            val chinese = zhResources.plurals.getValue(name)
            assertEquals("zh:$name quantities", setOf("other"), chinese.items.keys)
            chinese.items.forEach { (quantity, text) ->
                assertPlaceholders("zh:$name[$quantity]", text, totalArgs)
            }
        }
    }

    @Test
    fun `other locales carry only verified complete legacy translations and no partial new copy`() {
        val carriedNames = carriedTranslationKeys.map { PREFIX + it }.toSet()
        assertEquals(12, carriedNames.size)
        otherLocales.forEach { locale ->
            val resources = load("values-$locale")
            val copyStrings = resources.strings.filterKeys { it.startsWith(PREFIX) }
            assertEquals("values-$locale carried translations", carriedNames, copyStrings.keys)
            assertEquals(
                "values-$locale original legacy keys",
                legacyKeys,
                resources.strings.keys.filterNot { it.startsWith(PREFIX) }.toSet(),
            )
            assertTrue("values-$locale must not contain partial plurals", resources.plurals.isEmpty())
            copyStrings.forEach { (name, text) ->
                assertTrue("values-$locale:$name must not be blank", text.isNotBlank())
                assertNotEquals("values-$locale:$name must be translated", defaultResources.strings.getValue(name), text)
            }
            resources.strings.forEach { (name, text) ->
                assertTrue("values-$locale:$name must not be blank", text.isNotBlank())
            }
        }
    }

    private fun assertPlaceholders(name: String, text: String, expectedArgs: Int) {
        assertTrue("$name must not be blank", text.isNotBlank())
        val matches = PLACEHOLDER.findAll(text).toList()
        val found = matches.map { it.groupValues[1].toInt() }.sorted()
        assertEquals("$name has unexpected placeholders in: $text", (1..expectedArgs).toList(), found)
        assertTrue("$name must only use string placeholders: $text", matches.all { it.groupValues[2] == "s" })
        assertEquals("$name must not contain unescaped percent signs: $text", found.size, text.count { it == '%' })
    }

    private companion object {
        val PLACEHOLDER = Regex("""%(\d+)[$]([sd])""")

        val STRING_ARGS = mapOf(
            DangerousAppsCopyKey.SUBTITLE_FULL to 1,
            DangerousAppsCopyKey.SUBTITLE_FULL_VISIBLE to 2,
            DangerousAppsCopyKey.SUBTITLE_SCOPED to 1,
            DangerousAppsCopyKey.SUBTITLE_SCOPED_VISIBLE to 2,
            DangerousAppsCopyKey.VALUE_COUNT to 1,
            DangerousAppsCopyKey.THANOX_RETURNED_INTERFACE to 1,
            DangerousAppsCopyKey.SUMMARY_INSTALLER_PARTIAL to 2,
            DangerousAppsCopyKey.INSTALLER_AVAILABLE to 2,
            DangerousAppsCopyKey.INSTALLER_PARTIAL to 2,
            DangerousAppsCopyKey.INSTALLER_DETAIL_AVAILABLE to 1,
            DangerousAppsCopyKey.INSTALLER_DETAIL_PARTIAL to 3,
            DangerousAppsCopyKey.HEADER_PM_WITH_COUNT to 2,
            DangerousAppsCopyKey.LIST_JOIN_TWO to 2,
            DangerousAppsCopyKey.LIST_PLUS to 2,
            DangerousAppsCopyKey.DETAIL_PACKAGES to 1,
            DangerousAppsCopyKey.DETAIL_UIDS to 1,
            DangerousAppsCopyKey.ACTION_VIEW_TARGETS to 1,
            DangerousAppsCopyKey.ISSUE_LOW_VISIBLE_INVENTORY to 1,
            DangerousAppsCopyKey.ISSUE_PACKAGE_MANAGER_UNAVAILABLE to 1,
            DangerousAppsCopyKey.HMA_BEHAVIOR_UNSUPPORTED_API to 1,
            DangerousAppsCopyKey.HMA_BEHAVIOR_TARGET_SCOPE to 3,
            DangerousAppsCopyKey.HMA_BEHAVIOR_APPENDED to 2,
            DangerousAppsCopyKey.HMA_PROBE_NATIVE_SECCOMP_UNAVAILABLE to 1,
            DangerousAppsCopyKey.HMA_PROBE_UID_TASK_NATIVE_STATUS to 3,
            DangerousAppsCopyKey.HMA_PROBE_ANDROID17_PERMISSION_DISABLED to 1,
            DangerousAppsCopyKey.HMA_PROBE_UID_PERMISSION_UNAVAILABLE to 1,
            DangerousAppsCopyKey.HMA_BROADCAST_INITIAL_FAILURE to 1,
            DangerousAppsCopyKey.HMA_BROADCAST_COMPLETION to 9,
            DangerousAppsCopyKey.HMA_BROADCAST_MISMATCH to 9,
            DangerousAppsCopyKey.HMA_IME_COMPARISON_UNAVAILABLE to 1,
            DangerousAppsCopyKey.HMA_IME_SELECTED_NOT_REGISTERED to 1,
            DangerousAppsCopyKey.HMA_IME_REGISTERED_AND_VISIBLE to 1,
            DangerousAppsCopyKey.HMA_IME_QUERY_INCOMPLETE to 1,
            DangerousAppsCopyKey.HMA_IME_REMAINS_REGISTERED_MISSING_PACKAGE to 2,
            DangerousAppsCopyKey.HMA_UID_VISIBILITY_DETAIL to 10,
            DangerousAppsCopyKey.HMA_UID_PERMISSION_DETAIL to 10,
            DangerousAppsCopyKey.HMA_UID_PERMISSION_FINDING to 2,
            DangerousAppsCopyKey.HMA_UID_CORRELATION_DETAIL to 1,
            DangerousAppsCopyKey.HMA_SECCOMP_CLAIM_UNVERIFIED to 5,
            DangerousAppsCopyKey.HMA_SECCOMP_NO_SUPPRESSION to 3,
            DangerousAppsCopyKey.HMA_SECCOMP_FOREIGN_LISTENER to 2,
            DangerousAppsCopyKey.HMA_SECCOMP_FOREIGN_LISTENER_OLD_KERNEL to 2,
            DangerousAppsCopyKey.HMA_SECCOMP_SUPPRESSED_QUERIES to 6,
            DangerousAppsCopyKey.HMA_SECCOMP_TRAPPED_QUERY to 2,
            DangerousAppsCopyKey.HMA_SECCOMP_TRAPPED_INSTALL to 2,
            DangerousAppsCopyKey.HMA_SECCOMP_UNSUPPORTED to 3,
            DangerousAppsCopyKey.HMA_SECCOMP_RESTRICTED to 3,
            DangerousAppsCopyKey.HMA_SECCOMP_FAILED to 3,
            DangerousAppsCopyKey.HMA_SECCOMP_INCOMPLETE to 3,
            DangerousAppsCopyKey.HMA_SECCOMP_PHASE_INSTALL_RETURNED to 2,
            DangerousAppsCopyKey.HMA_SECCOMP_PHASE_INSTALL_REFUSED to 2,
            DangerousAppsCopyKey.HMA_SECCOMP_PHASE_CHILD_ENDED to 1,
            DangerousAppsCopyKey.HMA_SECCOMP_PHASE_QUERY_INCOMPLETE to 4,
            DangerousAppsCopyKey.HMA_CONTROL_STRICT_MODE_OBSERVED to 3,
            DangerousAppsCopyKey.HMA_CONTROL_PACKAGE_REPLIES to 1,
            DangerousAppsCopyKey.HMA_EXCEPTION_CONTROL_OUTCOMES to 2,
            DangerousAppsCopyKey.HMA_EXCEPTION_MISMATCH to 3,
            DangerousAppsCopyKey.HMA_EXCEPTION_OUTCOME_COUNT to 2,
            DangerousAppsCopyKey.OPLUS_COMPARISON_COUNTS to 3,
            DangerousAppsCopyKey.LIST_JOIN_LINES to 2,
        )

        /** Total placeholders per plural item, including the quantity argument at position 1. */
        val PLURAL_ARGS = mapOf(
            DangerousAppsCopyKey.SUBTITLE_TARGETS to 1,
            DangerousAppsCopyKey.VERDICT_RISKY_PACKAGES to 1,
            DangerousAppsCopyKey.SUMMARY_HIDDEN to 1,
            DangerousAppsCopyKey.SUMMARY_CATALOG_MATCH to 2,
            DangerousAppsCopyKey.SUMMARY_CATEGORY_COUNT to 1,
            DangerousAppsCopyKey.SUMMARY_CATALOG_MATCH_LOW_PM to 3,
            DangerousAppsCopyKey.SUMMARY_LOW_PM_INVENTORY to 1,
            DangerousAppsCopyKey.SUMMARY_HISTORY_MATCHED to 1,
            DangerousAppsCopyKey.HEADER_RUNTIME_SIGNALS to 1,
            DangerousAppsCopyKey.CONTEXT_INVENTORY_PACKAGES to 1,
            DangerousAppsCopyKey.METHOD_HITS to 1,
            DangerousAppsCopyKey.HISTORY_AVAILABLE_SEQUENCE to 2,
            DangerousAppsCopyKey.HISTORY_AVAILABLE_NO_SEQUENCE to 1,
        )
    }
}
