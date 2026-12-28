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

package com.eltavine.duckdetector.features.memory.ui.copy

import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryCopyKey
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

class MemoryCopyResourceParityTest {

    @Test
    fun `default and simplified Chinese define every copy key with the exact string plural split`() {
        val expectedStrings = MemoryCopyKey.entries.filterNot { it in PLURAL_ARITY }.map(::resourceName).toSet()
        val expectedPlurals = MemoryCopyKey.entries.filter { it in PLURAL_ARITY }.map(::resourceName).toSet()
        assertEquals(123, expectedStrings.size)
        assertEquals(6, expectedPlurals.size)
        LETTER_LOCALES.forEach { locale ->
            val resources = parse(locale)
            assertEquals("$locale copy string keys", expectedStrings, resources.copyStrings.keys)
            assertEquals("$locale copy plural keys", expectedPlurals, resources.copyPlurals.keys)
            assertEquals("$locale total string keys", 145, resources.strings.size)
            assertEquals("$locale total plural keys", 6, resources.plurals.size)
        }
    }

    @Test
    fun `legacy memory resources are preserved in every locale`() {
        val default = parse("values")
        val zh = parse("values-zh-rCN")
        assertEquals(LEGACY_SECTION_KEYS, default.strings.keys.filter { it in legacyNames() }.toSet())
        assertEquals(default.strings.keys, zh.strings.keys)
        CARRYING_LOCALES.forEach { locale ->
            val resources = parse("values-$locale")
            val legacy = resources.strings.keys.filterTo(mutableSetOf()) { it in legacyNames() }
            val expectedLegacy = if (locale == "zh-rTW") LEGACY_SECTION_KEYS else LEGACY_CARRIED_KEYS
            assertEquals("$locale legacy keys", expectedLegacy, legacy)
            assertTrue("$locale must keep no copy plurals", resources.copyPlurals.isEmpty())
            resources.copyStrings.forEach { (name, value) ->
                assertTrue("$locale/$name must not be blank", value.isNotBlank())
            }
        }
    }

    @Test
    fun `English and simplified Chinese have nonblank copy values and exact sequential placeholders`() {
        for (locale in LETTER_LOCALES) {
            val resources = parse(locale)
            for (key in MemoryCopyKey.entries.filterNot { it in PLURAL_ARITY }) {
                val name = resourceName(key)
                val value = resources.copyStrings.getValue(name)
                assertTrue("$locale/$name must not be blank", value.isNotBlank())
                assertPlaceholders("$locale/$name", value, STRING_ARITY[key] ?: 0)
            }
            for (key in MemoryCopyKey.entries.filter { it in PLURAL_ARITY }) {
                val name = resourceName(key)
                val items = resources.copyPlurals.getValue(name).items
                val quantities = if (locale == "values") setOf("one", "other") else setOf("other")
                assertEquals("$locale/$name plural quantities", quantities, items.keys)
                for ((quantity, value) in items) {
                    assertTrue("$locale/$name/$quantity must not be blank", value.isNotBlank())
                    assertPlaceholders("$locale/$name/$quantity", value, PLURAL_ARITY.getValue(key))
                }
            }
        }
    }

    @Test
    fun `other locales carry only matching legacy translations with identical placeholder arity`() {
        val english = parse("values")
        CARRYING_LOCALES.forEach { locale ->
            val resources = parse("values-$locale")
            val carried = resources.strings.filterKeys { it.startsWith(COPY_PREFIX) }
            assertEquals("values-$locale copy count", EXPECTED_CARRIED_COUNTS.getValue(locale), carried.size)
            carried.forEach { (name, value) ->
                val key = MemoryCopyKey.entries.single { resourceName(it) == name }
                assertFalse("$locale/$name must not carry a plural as text", key in PLURAL_ARITY)
                assertPlaceholders("$locale/$name", value, STRING_ARITY[key] ?: 0)
                assertTrue("$locale/$name must not be blank", value.isNotBlank())
                assertPlaceholders("values/$name", english.copyStrings.getValue(name), STRING_ARITY[key] ?: 0)
            }
        }
    }

    @Test
    fun `all Android string resources escape apostrophes instead of relying on XML entities`() {
        ALL_LOCALES.forEach { locale ->
            val raw = resourceFile(locale).readText()
            Regex("""\>([^<>]*)\<""").findAll(raw).forEach { match ->
                val text = match.groupValues[1]
                var index = 0
                while (index < text.length) {
                    val char = text[index++]
                    if (char == '\\') {
                        index++
                        continue
                    }
                    assertFalse(
                        "$locale contains an unescaped apostrophe in: $text",
                        char == '\'',
                    )
                }
            }
        }
    }

    private fun assertPlaceholders(name: String, value: String, arity: Int) {
        val found = FORMAT.findAll(value).map { it.value }.toList()
        assertEquals("$name placeholder positions", (1..arity).map { "%$it\$s" }, found)
        val remainder = FORMAT.replace(value, "")
        assertFalse("$name contains a stray percent in: $value", remainder.contains('%'))
    }

    private fun resourceName(key: MemoryCopyKey): String =
        "memory_copy_${key.name.lowercase()}"

    private fun legacyNames(): Set<String> =
        (LEGACY_CARRIED_KEYS + LEGACY_SECTION_ONLY_KEYS).toSet()

    private data class PluralResource(val items: Map<String, String>)

    private data class ParsedResources(
        val strings: Map<String, String>,
        val plurals: Map<String, PluralResource>,
    ) {
        val copyStrings: Map<String, String>
            get() = strings.filterKeys { it.startsWith(COPY_PREFIX) }
        val copyPlurals: Map<String, PluralResource>
            get() = plurals.filterKeys { it.startsWith(COPY_PREFIX) }
    }

    private fun parse(locale: String): ParsedResources {
        val strings = linkedMapOf<String, String>()
        val stringElements = resourceFile(locale).documentElement.getElementsByTagName("string")
        for (index in 0 until stringElements.length) {
            val element = stringElements.item(index) as Element
            val name = element.getAttribute("name")
            assertFalse("Duplicate string resource $name in $locale", strings.containsKey(name))
            strings[name] = androidText(element.textContent)
        }
        val plurals = linkedMapOf<String, PluralResource>()
        val pluralElements = resourceFile(locale).documentElement.getElementsByTagName("plurals")
        for (index in 0 until pluralElements.length) {
            val plural = pluralElements.item(index) as Element
            val name = plural.getAttribute("name")
            val items = linkedMapOf<String, String>()
            val children = plural.childNodes
            for (childIndex in 0 until children.length) {
                val item = children.item(childIndex) as? Element ?: continue
                if (item.tagName != "item") continue
                val quantity = item.getAttribute("quantity")
                assertFalse("Duplicate plural item $name/$quantity in $locale", items.containsKey(quantity))
                items[quantity] = androidText(item.textContent)
            }
            assertFalse("Duplicate plural resource $name in $locale", plurals.containsKey(name))
            plurals[name] = PluralResource(items)
        }
        return ParsedResources(strings, plurals)
    }

    private fun resourceFile(locale: String): File {
        var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val relativePaths = listOf(
            "src/main/res/$locale/strings.xml",
            "ui/src/main/res/$locale/strings.xml",
            "feature/memory/ui/src/main/res/$locale/strings.xml",
        )
        while (directory != null) {
            for (relative in relativePaths) {
                val candidate = File(directory, relative)
                if (candidate.isFile) return candidate
            }
            directory = directory.parentFile
        }
        error("Cannot locate memory $locale strings.xml from ${System.getProperty("user.dir")}")
    }

    private fun androidText(raw: String): String {
        val decoded = StringBuilder(raw.length)
        var index = 0
        while (index < raw.length) {
            val char = raw[index++]
            if (char != '\\' || index == raw.length) {
                decoded.append(char)
                continue
            }
            val escaped = raw[index++]
            when (escaped) {
                'n' -> decoded.append('\n')
                't' -> decoded.append('\t')
                'u' -> {
                    val hex = raw.substring(index, index + 4)
                    index += 4
                    decoded.append(hex.toInt(16).toChar())
                }
                else -> decoded.append(escaped)
            }
        }
        return decoded.toString()
    }

    private val File.documentElement: Element
        get() = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = false
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        }.newDocumentBuilder().parse(this).documentElement

    private companion object {
        const val COPY_PREFIX = "memory_copy_"
        val FORMAT = Regex("""%(\d+)\$[a-z]""")
        val LETTER_LOCALES = listOf("values", "values-zh-rCN")
        val CARRYING_LOCALES = listOf("ar", "ja", "ko", "pt-rBR", "th", "uk", "vi", "zh-rTW")
        val ALL_LOCALES = LETTER_LOCALES + CARRYING_LOCALES.map { "values-$it" }
        val EXPECTED_CARRIED_COUNTS = mapOf(
            "ar" to 40,
            "ja" to 42,
            "ko" to 42,
            "pt-rBR" to 42,
            "th" to 42,
            "uk" to 42,
            "vi" to 42,
            "zh-rTW" to 58,
        )
        val LEGACY_CARRIED_KEYS = setOf(
            "memory_section_function_hooks",
            "memory_section_mappings_fd_code",
            "memory_section_loader_visibility",
            "memory_section_impact",
            "memory_section_detection_methods",
            "memory_section_scan_summary",
        )
        val LEGACY_SECTION_ONLY_KEYS = setOf(
            "memory_section_code_integrity",
            "memory_metric_elf_crc",
            "memory_metric_external_view",
            "memory_metric_arm64_jumps",
            "memory_metric_anon_slabs",
            "memory_inspector_open_action",
            "memory_inspector_title",
            "memory_inspector_summary",
            "memory_inspector_close",
            "memory_inspector_overview",
            "memory_inspector_checked_elfs",
            "memory_inspector_jump_hits",
            "memory_inspector_anon_slabs",
            "memory_inspector_jit_caches",
            "memory_inspector_empty_title",
            "memory_inspector_empty_summary",
        )
        val LEGACY_SECTION_KEYS = LEGACY_CARRIED_KEYS + LEGACY_SECTION_ONLY_KEYS
        val STRING_ARITY = mapOf(
            MemoryCopyKey.SUBTITLE_READY to 1,
            MemoryCopyKey.VALUE_COUNT to 1,
            MemoryCopyKey.SUMMARY_VALUE_CHECKED_UNVERIFIED to 2,
            MemoryCopyKey.SUMMARY_VALUE_EXT_VERIFIED to 1,
            MemoryCopyKey.SUMMARY_VALUE_IN_PROC_CLEAN to 1,
            MemoryCopyKey.SUMMARY_FAILED_NATIVE_SNAPSHOT_DETAIL to 1,
            MemoryCopyKey.VALUE_PARTIAL to 1,
            MemoryCopyKey.VALUE_CLEAN_COUNT to 1,
            MemoryCopyKey.SCAN_ELF_TEXT_UNVERIFIED to 2,
            MemoryCopyKey.SCAN_ELF_TEXT_PROCESS_VM to 1,
            MemoryCopyKey.SCAN_ELF_TEXT_IN_PROC to 1,
            MemoryCopyKey.INSPECTOR_ACTION to 1,
            MemoryCopyKey.IMPACT_FAILED_NATIVE_SNAPSHOT_DETAIL to 1,
        )
        val PLURAL_ARITY = mapOf(
            MemoryCopyKey.VERDICT_DANGER to 1,
            MemoryCopyKey.PLURAL_HITS to 1,
            MemoryCopyKey.PLURAL_SLABS to 1,
            MemoryCopyKey.ALERT_JUMP_DETAIL to 1,
            MemoryCopyKey.ALERT_SLAB_TITLE to 0,
            MemoryCopyKey.ALERT_SLAB_DETAIL to 1,
        )
    }
}
