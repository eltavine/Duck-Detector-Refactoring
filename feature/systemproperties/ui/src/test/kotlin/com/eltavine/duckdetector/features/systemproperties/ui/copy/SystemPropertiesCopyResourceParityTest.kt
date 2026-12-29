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

package com.eltavine.duckdetector.features.systemproperties.ui.copy

import com.eltavine.duckdetector.features.systemproperties.presentation.copy.SystemPropertiesCopyKey
import com.eltavine.duckdetector.features.systemproperties.ui.copy.SystemPropertiesCopyResourceFixture.PREFIX
import com.eltavine.duckdetector.features.systemproperties.ui.copy.SystemPropertiesCopyResourceFixture.carriedTranslationKeys
import com.eltavine.duckdetector.features.systemproperties.ui.copy.SystemPropertiesCopyResourceFixture.legacyKeys
import com.eltavine.duckdetector.features.systemproperties.ui.copy.SystemPropertiesCopyResourceFixture.load
import com.eltavine.duckdetector.features.systemproperties.ui.copy.SystemPropertiesCopyResourceFixture.otherLocales
import com.eltavine.duckdetector.features.systemproperties.ui.copy.SystemPropertiesCopyResourceFixture.sameAsEnglishAllowed
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SystemPropertiesCopyResourceParityTest {

    private val defaultResources = load("values")
    private val zhResources = load("values-zh-rCN")

    @Test
    fun `default english contains every systemproperties string and plural without stale keys`() {
        val expectedStrings = SystemPropertiesCopyKey.entries
            .filter { it !in PLURAL_ARGS }
            .map(::resourceName)
            .toSet()
        val expectedPlurals = SystemPropertiesCopyKey.entries
            .filter { it in PLURAL_ARGS }
            .map(::resourceName)
            .toSet()
        assertEquals(240, expectedStrings.size)
        assertEquals(13, expectedPlurals.size)
        assertEquals(expectedStrings, defaultResources.strings.keys.filter { it.startsWith(PREFIX) }.toSet())
        assertEquals(expectedPlurals, defaultResources.plurals.keys)
        assertEquals(legacyKeys, defaultResources.strings.keys.filterNot { it.startsWith(PREFIX) }.toSet())
    }

    @Test
    fun `zh rCN defines exactly the same systemproperties copy keys as default english`() {
        assertEquals(defaultResources.strings.keys, zhResources.strings.keys)
        assertEquals(defaultResources.plurals.keys, zhResources.plurals.keys)
        assertEquals(240, zhResources.strings.keys.count { it.startsWith(PREFIX) })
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
        assertEquals(STRING_ARGS.keys.map(::resourceName).toSet(), placeholderNames)
    }

    @Test
    fun `all counted plurals define valid quantities with sequential placeholders`() {
        assertEquals(13, PLURAL_ARGS.size)
        assertEquals(PLURAL_ARGS.keys, SystemPropertiesCopyKey.entries.filter { it in PLURAL_ARGS }.toSet())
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
        assertEquals(23, carriedNames.size)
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
                val key = name.removePrefix(PREFIX)
                if (key !in sameAsEnglishAllowed) {
                    assertNotEquals(
                        "values-$locale:$name must be translated",
                        defaultResources.strings.getValue(name),
                        text,
                    )
                }
            }
            resources.strings.forEach { (name, text) ->
                assertTrue("values-$locale:$name must not be blank", text.isNotBlank())
            }
            val sections = legacyKeys.associate { legacy ->
                val suffix = legacy.removePrefix("systemproperties_section_")
                resources.strings.getValue(legacy) to resources.strings.getValue("${PREFIX}section_$suffix")
            }
            sections.forEach { (legacyValue, copyValue) ->
                assertEquals("values-$locale legacy section copy must stay verbatim", legacyValue, copyValue)
            }
        }
    }

    @Test
    fun `typed failure copy and rendered markers differ between default english and zh rCN`() {
        val noEvidence = "summary_no_evidence"
        val scanFailed = "summary_scan_failed"
        val fixedEnglish = mapOf(
            noEvidence to "No readable system properties, raw boot parameters, or build constants were collected.",
            scanFailed to "System Properties scan failed.",
            "impact_no_evidence" to "No readable system properties, raw boot parameters, or build constants were collected.",
            "impact_scan_failed" to "System Properties scan failed.",
            "placeholder_verified_boot_coherence" to "Verified boot coherence",
            "placeholder_build_type_fingerprint_tail" to "Build.TYPE &lt;&gt; fingerprint tail",
            "placeholder_prop_area_hole" to "prop_area hole: %1\$s",
        )
        val fixedChinese = mapOf(
            noEvidence to "未收集到可读取的系统属性、原始启动参数或构建常量。",
            scanFailed to "系统属性扫描失败。",
            "impact_no_evidence" to "未收集到可读取的系统属性、原始启动参数或构建常量。",
            "impact_scan_failed" to "系统属性扫描失败。",
            "placeholder_verified_boot_coherence" to "验证启动一致性",
            "placeholder_build_type_fingerprint_tail" to "Build.TYPE 与指纹尾部比对",
            "placeholder_prop_area_hole" to "prop_area 空洞：%1\$s",
        )
        listOf(
            "value_marker_unavailable" to ("&lt;unavailable&gt;" to "&lt;不可用&gt;"),
            "value_marker_missing" to ("&lt;missing&gt;" to "&lt;缺失&gt;"),
        ).forEach { (name, values) ->
            assertEquals(defaultResources.strings.getValue(PREFIX + name), values.first)
            assertEquals(zhResources.strings.getValue(PREFIX + name), values.second)
        }
        fixedEnglish.forEach { (name, value) ->
            assertEquals(value, defaultResources.strings.getValue(PREFIX + name))
        }
        fixedChinese.forEach { (name, value) ->
            assertEquals(value, zhResources.strings.getValue(PREFIX + name))
        }
    }

    private fun resourceName(key: SystemPropertiesCopyKey): String = PREFIX + key.name.lowercase()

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
            SystemPropertiesCopyKey.SUBTITLE_READY to 4,
            SystemPropertiesCopyKey.NUMBER to 1,
            SystemPropertiesCopyKey.SOURCE_LINE to 1,
            SystemPropertiesCopyKey.OBSERVED_LINE to 1,
            SystemPropertiesCopyKey.INLINE_SEPARATOR to 2,
            SystemPropertiesCopyKey.LINE_JOIN to 2,
            SystemPropertiesCopyKey.DETAIL_BLOCKS to 2,
            SystemPropertiesCopyKey.INFO_DETAIL to 3,
            SystemPropertiesCopyKey.METHOD_OBSERVED_RATIO to 2,
            SystemPropertiesCopyKey.METHOD_CHECKED to 1,
            SystemPropertiesCopyKey.METHOD_FULLY_CHECKED to 2,
            SystemPropertiesCopyKey.METHOD_OVERLAP_LINE to 1,
            SystemPropertiesCopyKey.METHOD_CONSISTENCY_UNSUPPORTED_FIELDS to 1,
            SystemPropertiesCopyKey.RULE_DETAIL_BASE to 2,
            SystemPropertiesCopyKey.RULE_DETAIL_EXPECTED to 2,
            SystemPropertiesCopyKey.RULE_DETAIL_CROSS to 2,
            SystemPropertiesCopyKey.RULE_DETAIL_EXPECTED_CROSS to 3,
            SystemPropertiesCopyKey.BUILD_DETAIL_MATCHED to 1,
            SystemPropertiesCopyKey.BUILD_DETAIL_COLLECTED to 1,
            SystemPropertiesCopyKey.ADB_DETAIL_ROOT_ONLY to 1,
            SystemPropertiesCopyKey.PROP_AREA_FOUND_HOLE to 1,
            SystemPropertiesCopyKey.PROP_AREA_DETAIL to 2,
            SystemPropertiesCopyKey.MAPPED_AREA_LINE to 2,
            SystemPropertiesCopyKey.MAPPED_AREA_PROPERTY to 1,
            SystemPropertiesCopyKey.MAPPED_LIBC_LINE to 1,
            SystemPropertiesCopyKey.BUILD_MISMATCH_FIELD to 2,
            SystemPropertiesCopyKey.BUILD_MISMATCH_LIBC to 1,
            SystemPropertiesCopyKey.BUILD_MISMATCH_MAPPED to 1,
            SystemPropertiesCopyKey.BUILD_MISMATCH_USED_PROPERTY to 3,
            SystemPropertiesCopyKey.MTIME_VALUE_ALL to 1,
            SystemPropertiesCopyKey.MTIME_VALUE_PARTIAL to 2,
            SystemPropertiesCopyKey.MTIME_OBSERVED_FALLBACK to 2,
            SystemPropertiesCopyKey.MTIME_LSTAT_FAILED to 1,
            SystemPropertiesCopyKey.SHARED_RAW_BOOT_DETAIL to 5,
            SystemPropertiesCopyKey.SHARED_VERIFIED_BOOT_DETAIL to 3,
            SystemPropertiesCopyKey.SHARED_BUILD_PROFILE_DETAIL to 2,
            SystemPropertiesCopyKey.SHARED_PARTITION_VERIFICATION_DETAIL to 1,
            SystemPropertiesCopyKey.SHARED_PARTITION_DISABLED_LINE to 1,
            SystemPropertiesCopyKey.SHARED_PARTITION_LOGGING_LINE to 1,
            SystemPropertiesCopyKey.SHARED_SOURCE_MISMATCH_OBSERVATION to 2,
            SystemPropertiesCopyKey.SHARED_FRAMEWORK_DRIFT_DETAIL to 4,
            SystemPropertiesCopyKey.SHARED_BUILD_TYPE_TAIL_DETAIL to 2,
            SystemPropertiesCopyKey.SHARED_BUILD_TAGS_TAIL_DETAIL to 2,
            SystemPropertiesCopyKey.SHARED_PROPERTY_BUILD_TYPE_TAIL_DETAIL to 2,
            SystemPropertiesCopyKey.SHARED_PROPERTY_BUILD_TAGS_TAIL_DETAIL to 2,
            SystemPropertiesCopyKey.PLACEHOLDER_PROP_AREA_HOLE to 1,
        )

        /** Total placeholders per plural item, including the quantity argument at position 1. */
        val PLURAL_ARGS = mapOf(
            SystemPropertiesCopyKey.SUBTITLE_HOLES to 1,
            SystemPropertiesCopyKey.VERDICT_DANGER to 1,
            SystemPropertiesCopyKey.VERDICT_WARNING to 1,
            SystemPropertiesCopyKey.METHOD_HITS to 1,
            SystemPropertiesCopyKey.METHOD_FALLBACK to 1,
            SystemPropertiesCopyKey.METHOD_DANGER to 1,
            SystemPropertiesCopyKey.METHOD_WARNING to 1,
            SystemPropertiesCopyKey.METHOD_MISMATCH to 1,
            SystemPropertiesCopyKey.METHOD_HOLE to 1,
            SystemPropertiesCopyKey.METHOD_PROP_AREA_SCANNED to 2,
            SystemPropertiesCopyKey.METHOD_CATALOG_DETAIL to 1,
            SystemPropertiesCopyKey.METHOD_MAPPED_DETAIL to 1,
            SystemPropertiesCopyKey.PROP_AREA_VALUE_HOLES to 1,
        )
    }
}
