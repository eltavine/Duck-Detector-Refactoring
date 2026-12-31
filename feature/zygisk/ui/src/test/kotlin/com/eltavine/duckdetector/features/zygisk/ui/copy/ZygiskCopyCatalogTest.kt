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

package com.eltavine.duckdetector.features.zygisk.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.zygisk.presentation.copy.ZygiskCopyKey
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import org.w3c.dom.Node

class ZygiskCopyCatalogTest {

    @Test
    fun `catalog binds every Zygisk copy key exactly once by resource kind`() {
        assertEquals(ZygiskCopyKey.entries.toSet(), ZygiskCopyCatalog.keys)
        assertEquals(ZygiskCopyKey.entries.size, ZygiskCopyCatalog.size)

        ZygiskCopyKey.entries.forEach { key ->
            val entry = ZygiskCopyCatalog[key]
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
        val entries = ZygiskCopyKey.entries.map { key ->
            key to requireNotNull(ZygiskCopyCatalog[key]) { "Missing copy binding for $key" }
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
        val expectedNames = ZygiskCopyKey.entries.map(::resourceName).toSet()

        assertEquals(expectedNames, en.allNames)
        assertEquals(expectedNames, zh.allNames)
        assertEquals(ZygiskCopyKey.entries.size, expectedNames.size)
        assertEquals(COPY_STRING_COUNT, en.strings.size)
        assertEquals(COPY_STRING_COUNT, zh.strings.size)
        assertEquals(PLURAL_KEYS.size, en.plurals.size)
        assertEquals(PLURAL_KEYS.size, zh.plurals.size)
        assertEquals(ZygiskCopyKey.entries.count { it !in PLURAL_KEYS }, COPY_STRING_COUNT)
    }

    @Test
    fun `placeholders and plural quantities agree with each key's typed arguments in English and zh-rCN`() {
        val locales = listOf("values" to loadCopyResources("values"), "values-zh-rCN" to loadCopyResources("values-zh-rCN"))
        ZygiskCopyKey.entries.forEach { key ->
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
        val keysByResourceName = ZygiskCopyKey.entries.associateBy(::resourceName)
        first.forEach { name ->
            assertTrue("$name must be translated in every carried locale", translations.values.all { name in it.strings })
            assertTrue("$name has an unexpected catalog name", name.startsWith("zygisk_copy_"))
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

    private fun expectedArgumentCount(key: ZygiskCopyKey): Int = ARGUMENT_COUNTS[key] ?: 0

    private fun resourceName(key: ZygiskCopyKey): String = "zygisk_copy_${key.name.lowercase()}"

    private fun resRoot(): File {
        val candidates = listOf(File("src/main/res"), File("feature/zygisk/ui/src/main/res"))
        return candidates.firstOrNull { it.isDirectory }
            ?: error("Cannot locate Zygisk resources from ${File(".").absolutePath}")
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
            if (!name.startsWith("zygisk_")) continue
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
            if (item.tagName == "item") items[item.getAttribute("quantity")] = item.textContent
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
            ZygiskCopyKey.SUBTITLE_READY,
            ZygiskCopyKey.VERDICT_NATIVE_DIRECT,
            ZygiskCopyKey.VERDICT_HEURISTIC_CONVERGED,
        )
        const val COPY_STRING_COUNT = 271
        const val CARRIED_TRANSLATION_COUNT = 60
        val ARGUMENT_COUNTS: Map<ZygiskCopyKey, Int> = mapOf(
            ZygiskCopyKey.METHOD_DETAIL_SOLIST_REASON to 1,
            ZygiskCopyKey.METHOD_DETAIL_SOLIST_ACCOUNTING to 11,
            ZygiskCopyKey.METHOD_DETAIL_SIMD to 2,
            ZygiskCopyKey.METHOD_DETAIL_STARTUP_PAIR_ROW to 3,
            ZygiskCopyKey.PROCFS_ORDINARY to 2,
            ZygiskCopyKey.PROCFS_ISOLATED to 2,
            ZygiskCopyKey.PROCFS_APP_ZYGOTE to 2,
            ZygiskCopyKey.PROCFS_SAMPLE to 2,
            ZygiskCopyKey.PROCFS_MISSING_REFERENCE to 1,
            ZygiskCopyKey.METHOD_DETAIL_STARTUP_STEPS_ROW to 1,
            ZygiskCopyKey.METHOD_DETAIL_STARTUP_COMPARISON_ORDINARY to 1,
            ZygiskCopyKey.METHOD_DETAIL_STARTUP_COMPARISON_ISOLATED to 1,
            ZygiskCopyKey.METHOD_DETAIL_STARTUP_COMPARISON_ROW to 9,
            ZygiskCopyKey.METHOD_DETAIL_ATEXIT to 7,
            ZygiskCopyKey.METHOD_DETAIL_PTHREAD to 6,
            ZygiskCopyKey.METHOD_SUMMARY_STARTUP_WITH_HINT to 2,
            ZygiskCopyKey.LIST_JOIN_TWO to 2,
            ZygiskCopyKey.LIST_JOIN_THREE to 3,
            ZygiskCopyKey.PROVIDER_SUMMARY_LIMITED to 1,
            ZygiskCopyKey.PROVIDER_DETAIL_BRIDGE to 1,
            ZygiskCopyKey.PROVIDER_DETAIL_LOCK to 1,
            ZygiskCopyKey.PROVIDER_DETAIL_SOCKET to 1,
            ZygiskCopyKey.PTRACE_LABEL to 1,
            ZygiskCopyKey.PTRACE_DETAIL_TRACED to 2,
            ZygiskCopyKey.PTRACE_DETAIL_UNTRACED to 1,
            ZygiskCopyKey.PTRACE_DETAIL_PID to 3,
            ZygiskCopyKey.PTRACE_DETAIL_CONTROLS to 2,
            ZygiskCopyKey.PTRACE_DETAIL_CALIBRATION to 3,
            ZygiskCopyKey.PTRACE_DETAIL_COLLECTION to 1,
            ZygiskCopyKey.FD_TRAP_DETAIL_SETUP_FAILED to 1,
            ZygiskCopyKey.FD_TRAP_DETAIL_VERIFY_FSTAT_FAILED to 1,
            ZygiskCopyKey.FD_TRAP_DETAIL_VERIFY_SURVIVED to 1,
            ZygiskCopyKey.SUBTITLE_READY to 3,
            ZygiskCopyKey.VERDICT_NATIVE_DIRECT to 1,
            ZygiskCopyKey.VERDICT_HEURISTIC_CONVERGED to 1,
        )
    }
}
