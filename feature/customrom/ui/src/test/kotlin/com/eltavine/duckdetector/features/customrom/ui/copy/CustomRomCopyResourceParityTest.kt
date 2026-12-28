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

import com.eltavine.duckdetector.features.customrom.presentation.copy.CustomRomCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CustomRomCopyResourceParityTest {

    private val defaultResources = parse(resourceFile("values"))
    private val zhResources = parse(resourceFile("values-zh-rCN"))

    @Test
    fun defaultEnglishResourcesContainEveryStringAndPluralWithNoStaleKeys() {
        val expectedStrings = CustomRomCopyKey.entries.filter { !it.isPlural() }.map { it.resourceName() }.toSet()
        val expectedPlurals = CustomRomCopyKey.entries.filter { it.isPlural() }.map { it.resourceName() }.toSet()
        assertEquals(132, expectedStrings.size)
        assertEquals(11, expectedPlurals.size)
        assertEquals(expectedStrings, defaultResources.strings.keys)
        assertEquals(expectedPlurals, defaultResources.plurals.keys)
    }

    @Test
    fun zhRcnDefinesExactlyTheSameKeysAsDefaultEnglish() {
        assertEquals(defaultResources.strings.keys, zhResources.strings.keys)
        assertEquals(defaultResources.plurals.keys, zhResources.plurals.keys)
        assertEquals(132, zhResources.strings.size)
        assertEquals(11, zhResources.plurals.size)
    }

    @Test
    fun everyLocaleHasDecodableNonBlankValuesAndProperlyEscapedRawXml() {
        ALL_LOCALES.forEach { locale ->
            val resources = parse(resourceFile(locale))
            resources.strings.forEach { (name, raw) ->
                assertRawAndroidEscaping("$locale:$name", raw)
                assertTrue("$locale:$name must decode to non-blank text", decodeAndroid(raw).isNotBlank())
            }
            resources.plurals.forEach { (name, plural) ->
                plural.items.forEach { (quantity, raw) ->
                    assertRawAndroidEscaping("$locale:$name[$quantity]", raw)
                    assertTrue("$locale:$name[$quantity] must not be blank", decodeAndroid(raw).isNotBlank())
                }
            }
        }
        assertEquals(22, defaultResources.plurals.values.sumOf { it.items.size })
        assertEquals(11, zhResources.plurals.values.sumOf { it.items.size })
    }

    @Test
    fun everyStringHasConsistentSequentialPlaceholdersAcrossEnglishAndChinese() {
        var placeholderKeys = 0
        defaultResources.strings.forEach { (name, rawEnglish) ->
            val rawChinese = zhResources.strings.getValue(name)
            val english = decodeAndroid(rawEnglish)
            val chinese = decodeAndroid(rawChinese)
            val englishPlaceholders = placeholders(english)
            val chinesePlaceholders = placeholders(chinese)
            assertEquals(
                "$name placeholders must match between English and zh-rCN",
                englishPlaceholders.sortedBy { it.first.toInt() },
                chinesePlaceholders.sortedBy { it.first.toInt() },
            )
            assertSequentialPlaceholders("$name", english, englishPlaceholders)
            assertSequentialPlaceholders("zh-rCN:$name", chinese, chinesePlaceholders)
            if (englishPlaceholders.isNotEmpty()) placeholderKeys++
        }
        assertEquals(27, placeholderKeys)
        assertEquals(
            setOf("1", "2", "3", "4"),
            defaultResources.strings.keys.flatMap { name ->
                placeholders(decodeAndroid(defaultResources.strings.getValue(name))).map { it.first }
            }.toSet(),
        )
    }

    @Test
    fun pluralsDefineTheRightQuantitiesAndMatchingPlaceholders() {
        val pluralKeys = CustomRomCopyKey.entries.filter { it.isPlural() }
        assertEquals(11, pluralKeys.size)
        pluralKeys.forEach { key ->
            val name = key.resourceName()
            val english = defaultResources.plurals.getValue(name)
            val chinese = zhResources.plurals.getValue(name)
            assertEquals("$name English quantities", setOf("one", "other"), english.items.keys)
            assertEquals("zh-rCN:$name quantities", setOf("other"), chinese.items.keys)
            val one = decodeAndroid(english.items.getValue("one"))
            val other = decodeAndroid(english.items.getValue("other"))
            val zhOther = decodeAndroid(chinese.items.getValue("other"))
            assertEquals("$name English plural placeholders must agree", placeholders(one).sortedBy { it.first.toInt() }, placeholders(other).sortedBy { it.first.toInt() })
            assertEquals("$name Chinese plural placeholders must match English", placeholders(other).sortedBy { it.first.toInt() }, placeholders(zhOther).sortedBy { it.first.toInt() })
            listOf("one" to one, "other" to other, "zh-other" to zhOther).forEach { (quantity, text) ->
                assertSequentialPlaceholders("$name[$quantity]", text, placeholders(text))
                assertEquals("$name[$quantity] must include exactly one counted argument", 1, placeholders(text).size)
            }
        }
    }

    @Test
    fun otherLocalesCarryOnlyTheCompleteLegacyTranslationKeys() {
        assertEquals(63, LEGACY_LOCALE_KEYS.size)
        assertTrue(defaultResources.strings.keys.containsAll(LEGACY_LOCALE_KEYS))
        LEGACY_LOCALES.forEach { locale ->
            val resources = parse(resourceFile("values-$locale"))
            assertEquals("values-$locale string keys", LEGACY_LOCALE_KEYS, resources.strings.keys)
            assertTrue("values-$locale must not define partial plurals", resources.plurals.isEmpty())
            resources.strings.forEach { (name, raw) ->
                val englishPlaceholders = placeholders(decodeAndroid(defaultResources.strings.getValue(name)))
                val localText = decodeAndroid(raw)
                val localPlaceholders = placeholders(localText)
                assertEquals(
                    "values-$locale:$name placeholders",
                    englishPlaceholders.sortedBy { it.first.toInt() },
                    localPlaceholders.sortedBy { it.first.toInt() },
                )
                assertSequentialPlaceholders("values-$locale:$name", localText, localPlaceholders)
            }
        }
    }

    @Test
    fun androidEscapeDecoderHandlesBackslashEscapesAndXmlEntities() {
        assertEquals(
            "It's \"ok\"\n\t\r\\ \u4e2d & <x>",
            decodeAndroid("It\\'s \\\"ok\\\"\\n\\t\\r\\\\ \\u4e2d &amp; &lt;x&gt;"),
        )
        assertEquals("它's", decodeAndroid("&#23427;\\'s"))
        assertTrue(hasUnescapedQuote("don't please", '\''))
        assertTrue(hasUnescapedQuote("don\\'t", '\'') == false)
        assertTrue(hasUnescapedQuote("a &apos; b", '\''))
    }

    private fun assertRawAndroidEscaping(name: String, raw: String) {
        assertFalse("$name must use \\' rather than &apos;: $raw", raw.contains("&apos;"))
        assertFalse("$name contains an unescaped apostrophe in raw XML: $raw", hasUnescapedQuote(raw, '\''))
        assertFalse("$name contains an unescaped double quote in raw XML: $raw", hasUnescapedQuote(raw, '"'))
    }

    private fun assertSequentialPlaceholders(name: String, decoded: String, found: List<Pair<String, String>>) {
        val indices = found.map { it.first.toInt() }.sorted()
        assertEquals("$name placeholders must be sequential: $decoded", (1..indices.size).toList(), indices)
        assertEquals("$name must not contain stray percent signs: $decoded", found.size, decoded.count { it == '%' })
        assertTrue("$name must use string placeholders with a type: $decoded", found.all { (_, type) -> type == "s" })
    }

    private fun placeholders(decoded: String): List<Pair<String, String>> =
        PLACEHOLDER.findAll(decoded).map { it.groupValues[1] to it.groupValues[2] }.toList()

    private fun hasUnescapedQuote(raw: String, quote: Char): Boolean {
        if (raw.contains("&apos;") && quote == '\'') return true
        var backslashes = 0
        raw.forEach { ch ->
            if (ch == quote && backslashes % 2 == 0) return true
            backslashes = if (ch == '\\') backslashes + 1 else 0
        }
        return false
    }

    private fun decodeAndroid(raw: String): String = decodeBackslashEscapes(decodeXmlEntities(raw))

    private fun decodeXmlEntities(text: String): String = XML_ENTITY.replace(text) { match ->
        val entity = match.groupValues[1]
        when {
            entity == "amp" -> "&"
            entity == "lt" -> "<"
            entity == "gt" -> ">"
            entity == "quot" -> "\""
            entity == "apos" -> "'"
            entity.startsWith("#x") || entity.startsWith("#X") -> {
                entity.drop(2).toIntOrNull(16)?.let { code -> String(Character.toChars(code)) } ?: match.value
            }
            entity.startsWith("#") -> {
                entity.drop(1).toIntOrNull()?.let { code -> String(Character.toChars(code)) } ?: match.value
            }
            else -> match.value
        }
    }

    private fun decodeBackslashEscapes(text: String): String {
        val output = StringBuilder()
        var index = 0
        while (index < text.length) {
            val ch = text[index]
            if (ch != '\\' || index + 1 >= text.length) {
                output.append(ch)
                index++
                continue
            }
            val next = text[index + 1]
            when (next) {
                'n' -> { output.append('\n'); index += 2 }
                't' -> { output.append('\t'); index += 2 }
                'r' -> { output.append('\r'); index += 2 }
                'u' -> {
                    val hex = if (index + 6 <= text.length) text.substring(index + 2, index + 6) else ""
                    val code = hex.toIntOrNull(16)
                    if (hex.length == 4 && code != null) {
                        output.append(code.toChar())
                        index += 6
                    } else {
                        output.append(next)
                        index += 2
                    }
                }
                else -> { output.append(next); index += 2 }
            }
        }
        return output.toString()
    }

    private fun CustomRomCopyKey.isPlural(): Boolean = name.startsWith("PLURAL_")

    private fun CustomRomCopyKey.resourceName(): String = "customrom_copy_${name.lowercase()}"

    private fun resourceFile(valuesDir: String): File {
        val relative = "feature/customrom/ui/src/main/res/$valuesDir/strings.xml"
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val rooted = File(candidate, relative)
            if (rooted.isFile) return rooted
            if (candidate.name == "ui" && candidate.parentFile?.name == "customrom") {
                val moduleLocal = File(candidate, "src/main/res/$valuesDir/strings.xml")
                if (moduleLocal.isFile) return moduleLocal
            }
            candidate = candidate.parentFile
        }
        error("Cannot locate $relative from user.dir=${System.getProperty("user.dir")}")
    }

    private data class PluralResource(val items: Map<String, String>)

    private data class ParsedResources(
        val strings: Map<String, String>,
        val plurals: Map<String, PluralResource>,
    )

    private fun parse(file: File): ParsedResources {
        val xml = file.readText()
        val pluralBlocks = PLURAL.findAll(xml).associate { match ->
            val items = ITEM.findAll(match.groupValues[2]).associate { it.groupValues[1] to it.groupValues[2] }
            match.groupValues[1] to PluralResource(items)
        }
        val stringEntries = STRING.findAll(xml).associate { it.groupValues[1] to it.groupValues[2] }
        return ParsedResources(stringEntries, pluralBlocks)
    }

    private companion object {
        val STRING = Regex("""<string\s+name="([^"]+)"[^>]*>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
        val PLURAL = Regex("""<plurals\s+name="([^"]+)"[^>]*>(.*?)</plurals>""", RegexOption.DOT_MATCHES_ALL)
        val ITEM = Regex("""<item\s+quantity="([^"]+)"[^>]*>(.*?)</item>""", RegexOption.DOT_MATCHES_ALL)
        val PLACEHOLDER = Regex("""%(\d+)[$]([sd])""")
        val XML_ENTITY = Regex("""&(#?[A-Za-z0-9]+);""")

        val LEGACY_LOCALES = listOf("ar", "ja", "ko", "pt-rBR", "th", "uk", "vi", "zh-rTW")
        val ALL_LOCALES = listOf("values", "values-zh-rCN") + LEGACY_LOCALES.map { "values-$it" }

        val LEGACY_LOCALE_KEYS = setOf(
            "customrom_copy_title", "customrom_copy_subtitle_ready_full", "customrom_copy_subtitle_ready_no_mod", "customrom_copy_verdict_loading",
            "customrom_copy_verdict_reduced", "customrom_copy_summary_loading", "customrom_copy_summary_failed", "customrom_copy_summary_detected",
            "customrom_copy_summary_native_unavailable", "customrom_copy_summary_reduced_coverage", "customrom_copy_summary_clean", "customrom_copy_label_roms",
            "customrom_copy_label_build", "customrom_copy_label_runtime", "customrom_copy_label_native", "customrom_copy_value_pending",
            "customrom_copy_value_none", "customrom_copy_value_unavailable", "customrom_copy_value_loaded", "customrom_copy_text_impact_gathering",
            "customrom_copy_text_impact_aftermarket", "customrom_copy_text_impact_attestation", "customrom_copy_text_impact_not_proof", "customrom_copy_text_impact_native_unavailable",
            "customrom_copy_text_impact_reduced_coverage", "customrom_copy_text_impact_no_common_traces", "customrom_copy_text_impact_absence_not_proof", "customrom_copy_label_system_properties",
            "customrom_copy_label_build_fields", "customrom_copy_label_modification", "customrom_copy_label_packages", "customrom_copy_label_services",
            "customrom_copy_label_reflection", "customrom_copy_detail_native_framework_unavailable", "customrom_copy_label_properties_checked", "customrom_copy_label_build_fields_checked",
            "customrom_copy_label_modification_props_checked", "customrom_copy_label_prop_area_contexts", "customrom_copy_label_prop_area_anomalies", "customrom_copy_label_prop_item_anomalies",
            "customrom_copy_label_packages_checked", "customrom_copy_label_package_visibility", "customrom_copy_label_named_services_checked", "customrom_copy_label_services_listed",
            "customrom_copy_label_native_library", "customrom_copy_value_full", "customrom_copy_value_unknown", "customrom_copy_label_method_property_scan",
            "customrom_copy_label_method_build_field_scan", "customrom_copy_label_method_modification_scan", "customrom_copy_label_method_package_scan", "customrom_copy_label_method_service_scan",
            "customrom_copy_label_method_reflection_scan", "customrom_copy_label_method_maps_injection", "customrom_copy_label_method_native_files", "customrom_copy_label_method_native_policy",
            "customrom_copy_label_method_native_symbols", "customrom_copy_section_build_signals", "customrom_copy_section_runtime_signals", "customrom_copy_section_framework_traces",
            "customrom_copy_section_impact", "customrom_copy_section_methods", "customrom_copy_section_scan_summary",
        )
    }
}
