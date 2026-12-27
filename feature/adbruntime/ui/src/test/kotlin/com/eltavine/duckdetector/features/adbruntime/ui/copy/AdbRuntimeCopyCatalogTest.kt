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

package com.eltavine.duckdetector.features.adbruntime.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.adbruntime.presentation.copy.AdbRuntimeCopyKey
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import org.w3c.dom.Node

class AdbRuntimeCopyCatalogTest {

    @Test
    fun `catalog binds every ADB Runtime copy key exactly once by resource kind`() {
        assertEquals(AdbRuntimeCopyKey.entries.toSet(), AdbRuntimeCopyCatalog.keys)
        assertEquals(AdbRuntimeCopyKey.entries.size, AdbRuntimeCopyCatalog.size)

        AdbRuntimeCopyKey.entries.forEach { key ->
            val entry = AdbRuntimeCopyCatalog[key]
            assertNotNull("Missing copy binding for $key", entry)
            if (key in PLURAL_KEYS) {
                assertTrue("$key must bind to a plural resource", entry is CopyEntry.Plural)
            } else {
                assertTrue("$key must bind to a string resource", entry is CopyEntry.Text)
            }
        }
    }

    @Test
    fun `every catalog resource id points at the key's own named resource`() {
        val stringIds = rIntFieldNames("string")
        val pluralIds = rIntFieldNames("plurals")
        assertEquals(AdbRuntimeCopyKey.entries.size - PLURAL_KEYS.size, stringIds.size)
        assertEquals(PLURAL_KEYS.size, pluralIds.size)

        AdbRuntimeCopyKey.entries.forEach { key ->
            val expectedName = resourceName(key)
            val entry = requireNotNull(AdbRuntimeCopyCatalog[key])
            if (key in PLURAL_KEYS) {
                assertTrue("$key must be Plural", entry is CopyEntry.Plural)
                assertEquals("$key plural binding", pluralIds[expectedName], (entry as CopyEntry.Plural).resourceId)
            } else {
                assertTrue("$key must be Text", entry is CopyEntry.Text)
                assertEquals("$key string binding", stringIds[expectedName], (entry as CopyEntry.Text).resourceId)
            }
        }
    }

    @Test
    fun `default English and zh-rCN resources contain exactly the catalog key set`() {
        val en = loadCopyResources("values")
        val zh = loadCopyResources("values-zh-rCN")
        val expectedNames = AdbRuntimeCopyKey.entries.map(::resourceName).toSet()

        assertEquals(expectedNames, en.allNames)
        assertEquals(expectedNames, zh.allNames)
        assertEquals(AdbRuntimeCopyKey.entries.size, expectedNames.size)
        assertEquals(COPY_STRING_COUNT, en.strings.size)
        assertEquals(COPY_STRING_COUNT, zh.strings.size)
        assertEquals(PLURAL_KEYS.size, en.plurals.size)
        assertEquals(PLURAL_KEYS.size, zh.plurals.size)
        assertEquals(AdbRuntimeCopyKey.entries.count { it !in PLURAL_KEYS }, COPY_STRING_COUNT)
    }

    @Test
    fun `placeholders and plural quantities agree with each key's typed arguments in English and zh-rCN`() {
        val locales = listOf("values" to loadCopyResources("values"), "values-zh-rCN" to loadCopyResources("values-zh-rCN"))
        AdbRuntimeCopyKey.entries.forEach { key ->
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
    fun `carried legacy translations ship as a complete placeholder-compatible subset in every locale`() {
        val english = loadCopyResources("values")
        val translatedLocales = listOf("ar", "ja", "ko", "pt-rBR", "th", "uk", "vi", "zh-rTW")
        val translations = translatedLocales.associateWith { loadCopyResources("values-$it") }
        val first = translations.values.first().allNames

        assertEquals(CARRIED_TRANSLATION_COUNT, first.size)
        assertEquals(
            (translatedLocales + "zh-rCN").map { "values-$it" }.toSet() + "values",
            discoverLocaleDirectories().toSet(),
        )
        translations.forEach { (locale, resources) ->
            assertEquals("$locale must not contain a partial carried translation set", first, resources.allNames)
            assertEquals("$locale must only carry string resources", emptySet<String>(), resources.plurals.keys)
            assertTrue("$locale carries an unknown key", resources.strings.keys.all { it in english.strings.keys })
        }
        val keysByResourceName = AdbRuntimeCopyKey.entries.associateBy(::resourceName)
        first.forEach { name ->
            assertTrue("$name must be translated in every carried locale", translations.values.all { name in it.strings })
            assertTrue("$name has an unexpected catalog name", name.startsWith("adbruntime_copy_"))
            val key = requireNotNull(keysByResourceName[name]) { "$name has no catalog key" }
            val argumentCount = expectedArgumentCount(key)
            translations.forEach { (locale, resources) ->
                val text = requireNotNull(resources.strings[name])
                assertTrue("$locale/$name is blank", text.isNotBlank())
                assertPlaceholders(text, argumentCount, "$locale/$name")
            }
        }
    }

    private fun discoverLocaleDirectories(): List<String> {
        val root = resRoot()
        return root.listFiles { file -> file.isDirectory && file.name.startsWith("values") }
            ?.map { it.name }
            ?.sorted()
            .orEmpty()
    }

    private fun assertPlaceholders(text: String, expectedCount: Int, context: String) {
        val expected = (1..expectedCount).map { "%${it}\$s" }
        val actual = PLACEHOLDER.findAll(text).map { it.value }.toList()
        assertEquals("$context placeholder indexes", expected, actual)
        assertEquals("$context must use only positional string placeholders", expectedCount, text.count { it == '%' })
    }

    private fun expectedArgumentCount(key: AdbRuntimeCopyKey): Int {
        return when (key) {
            AdbRuntimeCopyKey.VERDICT_CONTRADICTIONS -> 1
            AdbRuntimeCopyKey.DETAIL_FINDING_PROTOCOL_ENDPOINT,
            AdbRuntimeCopyKey.DETAIL_USB_RUNTIME_WITH_RAW,
            AdbRuntimeCopyKey.METHOD_PROTOCOL_SUMMARY,
            -> 3

            AdbRuntimeCopyKey.DETAIL_USB_RUNTIME,
            AdbRuntimeCopyKey.DETAIL_MDNS_ENDPOINT,
            -> 2

            AdbRuntimeCopyKey.DETAIL_PROTOCOL_RAW -> 1
            else -> 0
        }
    }

    private fun resourceName(key: AdbRuntimeCopyKey): String = "adbruntime_copy_${key.name.lowercase()}"

    private fun rIntFieldNames(kind: String): Map<String, Int> {
        val rClass = Class.forName("com.eltavine.duckdetector.features.adbruntime.ui.R\$$kind")
        return rClass.fields
            .filter { it.type == Int::class.javaPrimitiveType }
            .associate { field -> field.name to field.getInt(null) }
    }

    private fun resRoot(): File {
        val candidates = listOf(File("src/main/res"), File("feature/adbruntime/ui/src/main/res"))
        return candidates.firstOrNull { it.isDirectory }
            ?: error("Cannot locate ADB Runtime resources from ${File(".").absolutePath}")
    }

    private fun loadCopyResources(directory: String): CopyResources {
        val file = File(resRoot(), "$directory/strings.xml")
        check(file.isFile) { "Cannot locate ${file.path}" }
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
            if (!name.startsWith("adbruntime_")) continue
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
            AdbRuntimeCopyKey.VERDICT_CONTRADICTIONS,
            AdbRuntimeCopyKey.METHOD_PROTOCOL_SUMMARY,
        )
        const val COPY_STRING_COUNT = 89
        const val CARRIED_TRANSLATION_COUNT = 54
    }
}
