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

package com.eltavine.duckdetector.features.playintegrityfix.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.playintegrityfix.presentation.copy.PlayIntegrityFixCopyKey
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import org.w3c.dom.Node

class PlayIntegrityFixCopyCatalogTest {

    @Test
    fun `catalog binds every Play Integrity Fix copy key exactly once by resource kind`() {
        assertEquals(PlayIntegrityFixCopyKey.entries.toSet(), PlayIntegrityFixCopyCatalog.keys)
        assertEquals(PlayIntegrityFixCopyKey.entries.size, PlayIntegrityFixCopyCatalog.size)

        PlayIntegrityFixCopyKey.entries.forEach { key ->
            val entry = PlayIntegrityFixCopyCatalog[key]
            assertNotNull("Missing copy binding for $key", entry)
            if (key in PLURAL_KEYS) {
                assertTrue("$key must bind to a plural resource", entry is CopyEntry.Plural)
            } else {
                assertTrue("$key must bind to a string resource", entry is CopyEntry.Text)
            }
        }
    }

    @Test
    fun `every catalog binding exposes a distinct non-zero resource id of the expected kind`() {
        val entries = PlayIntegrityFixCopyKey.entries.map { key ->
            key to requireNotNull(PlayIntegrityFixCopyCatalog[key]) { "Missing copy binding for $key" }
        }
        val ids = entries.map { (key, entry) ->
            when (entry) {
                is CopyEntry.Text -> {
                    assertTrue("$key must not bind to a plural resource", key !in PLURAL_KEYS)
                    entry.resourceId
                }
                is CopyEntry.Plural -> {
                    assertTrue("$key must not bind to a string resource", key in PLURAL_KEYS)
                    entry.resourceId
                }
            }
        }
        assertTrue("Every catalog binding must reference a generated resource", ids.all { it != 0 })
        assertEquals("Catalog keys must bind to distinct resources", ids.size, ids.toSet().size)
        assertEquals(PLURAL_KEYS.size, entries.count { (_, entry) -> entry is CopyEntry.Plural })
        assertEquals(COPY_STRING_COUNT, entries.count { (_, entry) -> entry is CopyEntry.Text })
    }

    @Test
    fun `default English and zh-rCN resources contain exactly the catalog key set`() {
        val en = loadCopyResources("values")
        val zh = loadCopyResources("values-zh-rCN")
        val expectedNames = PlayIntegrityFixCopyKey.entries.map(::resourceName).toSet()

        assertEquals(expectedNames, en.allNames)
        assertEquals(expectedNames, zh.allNames)
        assertEquals(PlayIntegrityFixCopyKey.entries.size, expectedNames.size)
        assertEquals(COPY_STRING_COUNT, en.strings.size)
        assertEquals(COPY_STRING_COUNT, zh.strings.size)
        assertEquals(PLURAL_KEYS.size, en.plurals.size)
        assertEquals(PLURAL_KEYS.size, zh.plurals.size)
        assertEquals(PlayIntegrityFixCopyKey.entries.count { it !in PLURAL_KEYS }, COPY_STRING_COUNT)
    }

    @Test
    fun `placeholders and plural quantities agree with each key's typed arguments in English and zh-rCN`() {
        val locales = listOf("values" to loadCopyResources("values"), "values-zh-rCN" to loadCopyResources("values-zh-rCN"))
        PlayIntegrityFixCopyKey.entries.forEach { key ->
            val name = resourceName(key)
            val argumentCount = expectedArgumentCount(key)
            locales.forEach { (locale, resources) ->
                val context = "$locale/$name"
                if (key in PLURAL_KEYS) {
                    val items = resources.plurals[name]
                    assertNotNull("$context plural is missing", items)
                    val quantities = requireNotNull(items)
                    assertTrue("$context must define other", "other" in quantities)
                    if (locale == "values") {
                        assertEquals("$context English plural must define one and other", setOf("one", "other"), quantities.keys)
                    }
                    quantities.forEach { (quantity, text) ->
                        assertTrue("$context/$quantity is blank", text.isNotBlank())
                        assertPlaceholders(text, argumentCount, "$context/$quantity")
                    }
                } else {
                    val text = resources.strings[name]
                    assertNotNull("$context string is missing", text)
                    assertTrue("$context must not be blank", requireNotNull(text).isNotBlank())
                    assertPlaceholders(requireNotNull(text), argumentCount, context)
                }
            }
        }
    }

    @Test
    fun `known runtime trace labels match canonical English and provide zh-rCN translations`() {
        val en = loadCopyResources("values")
        val zh = loadCopyResources("values-zh-rCN")
        val expected = mapOf(
            PlayIntegrityFixCopyKey.LABEL_TRACE_KEYSTORE_ASSOCIATED_PIF to
                ("Keystore-associated PIF trace" to "与 Keystore 关联的 PIF 痕迹"),
            PlayIntegrityFixCopyKey.LABEL_TRACE_PIXEL_PROPS_RUNTIME to
                ("Pixel props runtime trace" to "Pixel 属性运行时痕迹"),
            PlayIntegrityFixCopyKey.LABEL_TRACE_PIF_RUNTIME to
                ("PIF runtime trace" to "PIF 运行时痕迹"),
        )

        expected.forEach { (key, texts) ->
            val name = resourceName(key)
            assertEquals("English text for $name", texts.first, en.strings[name])
            assertEquals("zh-rCN text for $name", texts.second, zh.strings[name])
            assertTrue(
                "zh-rCN translation for $name must differ from English",
                en.strings[name] != zh.strings[name],
            )
            assertEquals("Key $key must stay a non-plural string", 0, expectedArgumentCount(key))
            assertTrue("Key $key must not be plural", key !in PLURAL_KEYS)
        }
    }

    private fun assertPlaceholders(text: String, expectedCount: Int, context: String) {
        val expected = (1..expectedCount).map { "%${it}\$s" }
        val actual = PLACEHOLDER.findAll(text).map { it.value }.toList()
        assertEquals("$context placeholder indexes", expected, actual)
        assertEquals("$context must use only positional string placeholders", expectedCount, text.count { it == '%' })
    }

    private fun expectedArgumentCount(key: PlayIntegrityFixCopyKey): Int {
        return when (key) {
            PlayIntegrityFixCopyKey.SUBTITLE_READY -> 4
            PlayIntegrityFixCopyKey.LABEL_SOURCE_MISMATCH,
            PlayIntegrityFixCopyKey.DETAIL_SOURCE,
            PlayIntegrityFixCopyKey.DETAIL_CATEGORY,
            PlayIntegrityFixCopyKey.DETAIL_PREFERRED_SOURCE,
            PlayIntegrityFixCopyKey.DETAIL_VALUE,
            PlayIntegrityFixCopyKey.DETAIL_NON_EMPTY_SOURCES,
            PlayIntegrityFixCopyKey.VERDICT_DANGER,
            PlayIntegrityFixCopyKey.VERDICT_REVIEW,
            PlayIntegrityFixCopyKey.METHOD_SUMMARY_HITS,
            PlayIntegrityFixCopyKey.METHOD_SUMMARY_FALLBACKS,
            PlayIntegrityFixCopyKey.METHOD_SUMMARY_TRACES,
            PlayIntegrityFixCopyKey.METHOD_SUMMARY_MISMATCHES,
            -> 1

            PlayIntegrityFixCopyKey.DETAIL_SOURCE_VALUE -> 2
            else -> 0
        }
    }

    private fun resourceName(key: PlayIntegrityFixCopyKey): String {
        return when (key) {
            PlayIntegrityFixCopyKey.SECTION_SPOOF_PROPERTIES -> "playintegrityfix_section_spoof_properties"
            PlayIntegrityFixCopyKey.SECTION_CROSS_SOURCE_CONSISTENCY -> "playintegrityfix_section_cross_source_consistency"
            PlayIntegrityFixCopyKey.SECTION_RUNTIME_TRACES -> "playintegrityfix_section_runtime_traces"
            PlayIntegrityFixCopyKey.SECTION_IMPACT -> "playintegrityfix_section_impact"
            PlayIntegrityFixCopyKey.SECTION_DETECTION_METHODS -> "playintegrityfix_section_detection_methods"
            PlayIntegrityFixCopyKey.SECTION_SCAN_SUMMARY -> "playintegrityfix_section_scan_summary"
            else -> "playintegrityfix_copy_${key.name.lowercase()}"
        }
    }

    private fun loadCopyResources(directory: String): CopyResources {
        val relative = "src/main/res/$directory/strings.xml"
        val file = listOf(File(relative), File("feature/playintegrityfix/ui/$relative")).firstOrNull { it.isFile }
            ?: error("Cannot locate $relative from ${File(".").absolutePath}")
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false)
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
        factory.isExpandEntityReferences = false
        val root = factory.newDocumentBuilder().parse(file).documentElement
        val strings = linkedMapOf<String, String>()
        val plurals = linkedMapOf<String, Map<String, String>>()
        val children = root.childNodes
        for (index in 0 until children.length) {
            val node = children.item(index)
            if (node.nodeType != Node.ELEMENT_NODE) continue
            val element = node as Element
            val name = element.getAttribute("name")
            if (!name.startsWith("playintegrityfix_")) continue
            when (element.tagName) {
                "string" -> strings[name] = element.textContent
                "plurals" -> plurals[name] = readPluralItems(element)
            }
        }
        return CopyResources(strings, plurals)
    }

    private fun readPluralItems(element: Element): Map<String, String> {
        val items = linkedMapOf<String, String>()
        val children = element.childNodes
        for (index in 0 until children.length) {
            val node = children.item(index)
            if (node.nodeType != Node.ELEMENT_NODE) continue
            val item = node as Element
            if (item.tagName == "item") {
                items[item.getAttribute("quantity")] = item.textContent
            }
        }
        return items
    }

    private data class CopyResources(
        val strings: Map<String, String>,
        val plurals: Map<String, Map<String, String>>,
    ) {
        val allNames: Set<String> = strings.keys + plurals.keys
    }

    private companion object {
        val PLACEHOLDER = Regex("%([0-9]+)\\$[a-zA-Z]")
        val PLURAL_KEYS = setOf(
            PlayIntegrityFixCopyKey.VERDICT_DANGER,
            PlayIntegrityFixCopyKey.VERDICT_REVIEW,
            PlayIntegrityFixCopyKey.METHOD_SUMMARY_HITS,
            PlayIntegrityFixCopyKey.METHOD_SUMMARY_FALLBACKS,
            PlayIntegrityFixCopyKey.METHOD_SUMMARY_TRACES,
            PlayIntegrityFixCopyKey.METHOD_SUMMARY_MISMATCHES,
        )
        const val COPY_STRING_COUNT = 110
    }
}
