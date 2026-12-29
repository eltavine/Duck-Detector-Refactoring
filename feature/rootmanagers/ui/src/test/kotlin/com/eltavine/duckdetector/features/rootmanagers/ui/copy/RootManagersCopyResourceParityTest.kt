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
import com.eltavine.duckdetector.features.rootmanagers.presentation.copy.RootManagersCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class RootManagersCopyResourceParityTest {

    private val defaultResources = parse(resourceFile("values"))
    private val zhResources = parse(resourceFile("values-zh-rCN"))

    @Test
    fun `default english contains every card copy plus retained consent and clipboard strings`() {
        assertEquals(127, RootManagersCopyKey.entries.size)
        assertEquals(expectedDefaultKeys(), defaultResources.strings.keys)
        assertEquals(136, defaultResources.strings.size)
        assertTrue(defaultResources.plurals.isEmpty())
        defaultResources.strings.forEach { (name, text) ->
            assertTrue("default:$name must not be blank", text.isNotBlank())
        }
    }

    @Test
    fun `simplified chinese defines exactly the same keys with complete translations`() {
        assertEquals(defaultResources.strings.keys, zhResources.strings.keys)
        assertEquals(defaultResources.plurals.keys, zhResources.plurals.keys)
        assertEquals(136, zhResources.strings.size)
        assertTrue(zhResources.plurals.isEmpty())
        val symbolicOnly = setOf(
            RootManagersCopyKey.LIST_COMMA,
            RootManagersCopyKey.COUNT_VALUE,
            RootManagersCopyKey.VALUE_COUNT_OF_COUNT,
            RootManagersCopyKey.LIST_NEWLINE,
        ).map { it.resourceName() }.toSet()
        RootManagersCopyKey.entries
            .filter { it !in SECTION_KEYS }
            .forEach { key ->
                val name = key.resourceName()
                val text = zhResources.strings.getValue(name)
                assertTrue("zh:$name must not be blank", text.isNotBlank())
                if (name !in symbolicOnly) {
                    assertTrue("zh:$name must contain Chinese text but was '$text'", HAN.containsMatchIn(text))
                }
                if (key != RootManagersCopyKey.COUNT_VALUE && key != RootManagersCopyKey.LIST_NEWLINE) {
                    assertFalse("zh:$name must not silently reuse English", text == defaultResources.strings[name])
                }
            }
        assertEquals("Root 管理器", zhResources.strings["rootmanagers_copy_title"])
        assertEquals("问题", zhResources.strings["rootmanagers_copy_label_issues"])
        assertEquals("%1\$s、%2\$s", zhResources.strings["rootmanagers_copy_list_comma"])
        assertEquals("标签", zhResources.strings["rootmanagers_copy_anchor_label"])
    }

    @Test
    fun `other locales carry only verified legacy translations and omit unsafe entries`() {
        assertEquals(8, OTHER_LOCALES.size)
        OTHER_LOCALES.forEach { locale ->
            val strings = parse(resourceFile("values-$locale")).strings
            val expected = BASE_EXISTING_KEYS + (LEGACY_CARRIED_KEYS - EXCLUDED_BY_LOCALE[locale].orEmpty())
            assertEquals("values-$locale resource keys", expected, strings.keys)
            strings.forEach { (name, text) ->
                assertTrue("values-$locale:$name must not be blank", text.isNotBlank())
            }
            EXCLUDED_BY_LOCALE[locale].orEmpty().forEach { name ->
                assertFalse("values-$locale must not carry unreliable $name", strings.containsKey(name))
            }
            assertTrue("values-$locale must not contain partial plurals", parse(resourceFile("values-$locale")).plurals.isEmpty())
        }
        val validIssueLabels = OTHER_LOCALES
            .mapNotNull { locale -> parse(resourceFile("values-$locale")).strings["rootmanagers_copy_label_issues"] }
            .toSet()
        assertEquals(setOf("Problemas", "問題"), validIssueLabels)
    }

    @Test
    fun `every copied resource has the exact sequential placeholders the mapper supplies`() {
        val defaults = defaultResources.strings
        RootManagersCopyKey.entries.map { it to it.resourceName() }.forEach { (key, name) ->
            val expected = PLACEHOLDER_ARGS[key] ?: 0
            assertPlaceholders("default:$name", defaults.getValue(name), expected)
            assertPlaceholders("zh-rCN:$name", zhResources.strings.getValue(name), expected)
        }
        OTHER_LOCALES.forEach { locale ->
            val strings = parse(resourceFile("values-$locale")).strings
            LEGACY_CARRIED_KEYS.filter { it !in EXCLUDED_BY_LOCALE[locale].orEmpty() }.forEach { name ->
                val expected = PLACEHOLDER_ARGS[ENTRY_BY_RESOURCE.getValue(name)] ?: 0
                assertPlaceholders("values-$locale:$name", strings.getValue(name), expected)
            }
        }
        assertEquals(
            PLACEHOLDER_ARGS.keys.map { it.resourceName() }.toSet(),
            defaults.keys.filter { it in ENTRY_BY_RESOURCE.keys && defaults.getValue(it).contains('%') }.toSet(),
        )
    }

    private fun assertPlaceholders(name: String, text: String, expectedArgs: Int) {
        assertTrue("$name must not be blank", text.isNotBlank())
        val found = PLACEHOLDER.findAll(text).map { it.groupValues[1].toInt() }.toList()
        assertEquals("$name unexpected placeholders in: $text", (1..expectedArgs).toList(), found.sorted())
        assertEquals("$name contains non-string or escaped percent in: $text", found.size, text.count { it == '%' })
        assertFalse("$name must normalize integer placeholders: $text", INTEGER_PLACEHOLDER.containsMatchIn(text))
    }

    private fun RootManagersCopyKey.resourceName(): String = when (this) {
        in SECTION_KEYS -> when (this) {
            RootManagersCopyKey.SECTION_MATCHES -> "root_managers_section_matches"
            RootManagersCopyKey.SECTION_PROFILES -> "root_managers_section_profiles"
            RootManagersCopyKey.SECTION_IMPACT -> "root_managers_section_impact"
            RootManagersCopyKey.SECTION_METHODS -> "root_managers_section_detection_methods"
            else -> "root_managers_section_scan"
        }
        else -> "rootmanagers_copy_${name.lowercase()}"
    }

    private fun expectedDefaultKeys(): Set<String> =
        RootManagersCopyKey.entries.map { it.resourceName() }.toSet() + RETAINED_EXISTING_KEYS

    private fun resourceFile(valuesDir: String): File {
        val relative = "feature/rootmanagers/ui/src/main/res/$valuesDir/strings.xml"
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val rooted = File(candidate, relative)
            if (rooted.isFile) return rooted
            if (candidate.name == "ui" && candidate.parentFile?.name == "rootmanagers") {
                val moduleLocal = File(candidate, "src/main/res/$valuesDir/strings.xml")
                if (moduleLocal.isFile) return moduleLocal
            }
            candidate = candidate.parentFile
        }
        error("Cannot locate $relative from user.dir=${System.getProperty("user.dir")}")
    }

    private data class ParsedResources(
        val strings: Map<String, String>,
        val plurals: Map<String, String>,
    )

    private fun parse(file: File): ParsedResources {
        val xml = file.readText()
        val strings = STRING.findAll(xml).associate { it.groupValues[1] to it.groupValues[2] }
        val plurals = PLURAL.findAll(xml).associate { it.groupValues[1] to it.groupValues[2] }
        return ParsedResources(strings, plurals)
    }

    private companion object {
        val STRING = Regex("""<string\s+name="([^"]+)"[^>]*>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
        val PLURAL = Regex("""<plurals\s+name="([^"]+)"[^>]*>(.*?)</plurals>""", RegexOption.DOT_MATCHES_ALL)
        val PLACEHOLDER = Regex("""%(\d+)[$]s""")
        val INTEGER_PLACEHOLDER = Regex("""%\d+[$][diu]""")
        val HAN = Regex("""[\u4e00-\u9fff]""")

        val SECTION_KEYS = setOf(
            RootManagersCopyKey.SECTION_MATCHES,
            RootManagersCopyKey.SECTION_PROFILES,
            RootManagersCopyKey.SECTION_IMPACT,
            RootManagersCopyKey.SECTION_METHODS,
            RootManagersCopyKey.SECTION_SCAN,
        )

        val ENTRY_BY_RESOURCE: Map<String, RootManagersCopyKey> =
            RootManagersCopyKey.entries.associateBy { key ->
                when (key) {
                    RootManagersCopyKey.SECTION_MATCHES -> "root_managers_section_matches"
                    RootManagersCopyKey.SECTION_PROFILES -> "root_managers_section_profiles"
                    RootManagersCopyKey.SECTION_IMPACT -> "root_managers_section_impact"
                    RootManagersCopyKey.SECTION_METHODS -> "root_managers_section_detection_methods"
                    RootManagersCopyKey.SECTION_SCAN -> "root_managers_section_scan"
                    else -> "rootmanagers_copy_${key.name.lowercase()}"
                }
            }

        val PLACEHOLDER_ARGS: Map<RootManagersCopyKey, Int> = mapOf(
            RootManagersCopyKey.SUBTITLE_READY to 3,
            RootManagersCopyKey.SUMMARY_CONCEALED_MANAGER to 2,
            RootManagersCopyKey.SUMMARY_MANAGER_FOUND to 3,
            RootManagersCopyKey.SUMMARY_PERMISSION_ANCHOR to 2,
            RootManagersCopyKey.SUMMARY_PARTIAL to 1,
            RootManagersCopyKey.SUMMARY_CLEAN to 3,
            RootManagersCopyKey.LIST_COMMA to 2,
            RootManagersCopyKey.COUNT_VALUE to 1,
            RootManagersCopyKey.LABEL_USER to 1,
            RootManagersCopyKey.PROFILE_VALUE_SEARCHED to 1,
            RootManagersCopyKey.PROFILE_VALUE_SEARCHED_MATCHED to 2,
            RootManagersCopyKey.ENTRY_DETAIL to 5,
            RootManagersCopyKey.ENTRY_SIGNED_WITH_KEY to 1,
            RootManagersCopyKey.ENTRY_PAYLOAD to 1,
            RootManagersCopyKey.VALUE_COUNT_OF_COUNT to 2,
            RootManagersCopyKey.VALUE_COUNT_READ_FAILED to 2,
            RootManagersCopyKey.ISSUE_PROFILE_LIST_DENIED to 1,
            RootManagersCopyKey.ISSUE_PROFILE_DENIED to 2,
            RootManagersCopyKey.ISSUE_PROFILE_NO_LAUNCHER_ACTIVITY to 1,
            RootManagersCopyKey.ISSUE_PACKAGE_SWEEP_UNAVAILABLE to 1,
            RootManagersCopyKey.ISSUE_CERTIFICATES_MISSING to 1,
            RootManagersCopyKey.ISSUE_PAYLOAD_DIRECTORIES_UNREADABLE to 1,
            RootManagersCopyKey.LIST_NEWLINE to 2,
            RootManagersCopyKey.CANARY_DETAIL_RATE_LIMIT_COOLDOWN to 1,
            RootManagersCopyKey.CANARY_DETAIL_INSTALLER_STATUS to 2,
        )

        val OTHER_LOCALES = listOf("ar", "ja", "ko", "pt-rBR", "th", "uk", "vi", "zh-rTW")

        val BASE_EXISTING_KEYS: Set<String> = setOf(
            "root_managers_section_matches",
            "root_managers_section_profiles",
            "root_managers_section_scan",
            "root_managers_diagnostic_clipboard_label",
            "installer_canary_title",
            "installer_canary_headline",
            "installer_canary_detail",
            "installer_canary_allow",
            "installer_canary_decline",
            "installer_canary_granted",
            "installer_canary_disabled",
            "installer_canary_declined_detail",
            "root_managers_section_impact",
            "root_managers_section_detection_methods",
        )

        val RETAINED_EXISTING_KEYS: Set<String> = BASE_EXISTING_KEYS - SECTION_KEYS.map { key ->
            when (key) {
                RootManagersCopyKey.SECTION_MATCHES -> "root_managers_section_matches"
                RootManagersCopyKey.SECTION_PROFILES -> "root_managers_section_profiles"
                RootManagersCopyKey.SECTION_IMPACT -> "root_managers_section_impact"
                RootManagersCopyKey.SECTION_METHODS -> "root_managers_section_detection_methods"
                else -> "root_managers_section_scan"
            }
        }.toSet()

        val NO_LEGACY_SOURCE = setOf(
            RootManagersCopyKey.LIST_COMMA,
            RootManagersCopyKey.COUNT_VALUE,
            RootManagersCopyKey.ANCHOR_LABEL,
            RootManagersCopyKey.ISSUE_LAUNCHER_SERVICE_UNAVAILABLE,
            RootManagersCopyKey.ISSUE_PROFILE_LIST_DENIED,
            RootManagersCopyKey.ISSUE_NO_ACCESSIBLE_PROFILES,
            RootManagersCopyKey.ISSUE_NO_PROFILE_WITH_LAUNCHER_ACTIVITY,
            RootManagersCopyKey.ISSUE_PROFILE_DENIED,
            RootManagersCopyKey.ISSUE_PROFILE_NO_LAUNCHER_ACTIVITY,
            RootManagersCopyKey.ISSUE_PACKAGE_SWEEP_UNAVAILABLE,
            RootManagersCopyKey.ISSUE_ZYGOTE_PRELOAD_FIELD_UNAVAILABLE,
            RootManagersCopyKey.ISSUE_CERTIFICATES_MISSING,
            RootManagersCopyKey.ISSUE_PAYLOAD_DIRECTORIES_UNREADABLE,
            RootManagersCopyKey.LIST_NEWLINE,
            RootManagersCopyKey.CANARY_DETAIL_RESEARCHED_PLATFORM_RANGE,
            RootManagersCopyKey.CANARY_DETAIL_HOST_SIGNED_ASSET_MISSING,
            RootManagersCopyKey.CANARY_DETAIL_UPDATE_PACKAGES_PERMISSION_MISSING,
            RootManagersCopyKey.CANARY_DETAIL_SOURCE_INSTALL_AUTHORIZATION_UNAVAILABLE,
            RootManagersCopyKey.CANARY_DETAIL_ANOTHER_PROBE_OWNS_SESSION,
            RootManagersCopyKey.CANARY_DETAIL_RATE_LIMIT_COOLDOWN,
            RootManagersCopyKey.CANARY_DETAIL_UNEXPECTED_INSTALLATION_SUCCESS,
            RootManagersCopyKey.CANARY_DETAIL_INSTALLER_STATUS,
            RootManagersCopyKey.CANARY_DETAIL_CALLBACK_TIMED_OUT,
        )

        val LEGACY_CARRIED_KEYS: Set<String> = RootManagersCopyKey.entries
            .filter { it !in SECTION_KEYS && it !in NO_LEGACY_SOURCE }
            .map { "rootmanagers_copy_${it.name.lowercase()}" }
            .toSet()
            .also { assertEquals(99, it.size) }

        val EXCLUDED_BY_LOCALE: Map<String, Set<String>> = mapOf(
            "ar" to setOf(
                "summary_scanning",
                "summary_failed",
                "summary_match_not_root",
                "summary_enumeration_unavailable",
                "summary_profiles_not_enumerated",
                "label_issues",
            ),
            "ja" to setOf("label_issues"),
            "ko" to setOf("label_issues"),
            "pt-rBR" to setOf("entry_payload"),
            "th" to setOf("anchor_zygote_preload", "label_issues"),
            "uk" to setOf("entry_payload", "label_issues"),
            "vi" to setOf("entry_payload", "label_issues"),
        ).mapValues { (_, names) -> names.map { "rootmanagers_copy_$it" }.toSet() }
    }
}
