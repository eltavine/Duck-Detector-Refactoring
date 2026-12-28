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
import com.eltavine.duckdetector.features.tee.domain.copy.TeeSecondaryCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.TeeUiCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class TeeCopyResourceParityTest {

    private data class ParsedResources(
        val strings: Map<String, String>,
        val plurals: Map<String, Map<String, String>>,
        val raw: String,
    )

    private val english = parseCopyResources("values")
    private val chinese = parseCopyResources("values-zh-rCN")
    // Two catalog keys intentionally reuse already-shipped feature strings instead of copying them.
    private val reusedLegacyKeys =
        setOf("tee_footer_action_count", "tee_certificate_chain_title") +
            TeeSecondaryCopyKey.entries.map { it.resourceName }
    private val englishLegacy = parse(legacyResourceFile("values"))
    private val chineseLegacy = parse(legacyResourceFile("values-zh-rCN"))

    @Test
    fun defaultEnglishBindsExactlyTheCatalogResources() {
        val expectedStrings = mutableSetOf<String>()
        val expectedPlurals = mutableSetOf<String>()
        TeeCopyCatalog.keys.map { it as TeeUiCopyKey }.forEach { key ->
            when (val entry = TeeCopyCatalog[key]) {
                is CopyEntry.Text -> expectedStrings += key.resourceName
                is CopyEntry.Plural -> expectedPlurals += key.resourceName
                null -> error("unbound $key")
            }
        }
        assertEquals(580, expectedStrings.size)
        assertEquals(543, english.strings.size)
        assertEquals(reusedLegacyKeys, expectedStrings - english.strings.keys)
        assertTrue(englishLegacy.strings.keys.containsAll(reusedLegacyKeys))
        assertEquals(6, expectedPlurals.size)
        assertEquals(expectedStrings, english.strings.keys + reusedLegacyKeys)
        assertEquals(expectedPlurals, english.plurals.keys)
        assertEquals(586, TeeCopyCatalog.size)
    }

    @Test
    fun zhRcnDefinesExactlyTheEnglishKeysAndPluralQuantities() {
        assertEquals(english.strings.keys, chinese.strings.keys)
        assertEquals(english.plurals.keys, chinese.plurals.keys)
        assertEquals(543, chinese.strings.size)
        assertEquals(6, chinese.plurals.size)
        assertTrue(chineseLegacy.strings.keys.containsAll(reusedLegacyKeys))
        english.plurals.forEach { (name, items) ->
            assertEquals("English $name quantities", setOf("one", "other"), items.keys)
        }
        chinese.plurals.forEach { (name, items) ->
            assertEquals("zh-rCN $name quantities", setOf("one", "other"), items.keys)
        }
    }

    @Test
    fun everyLocaleValueIsNonBlankAndApostrophesStayEscaped() {
        listOf(english, chinese).forEach { resources ->
            val rawApostrophe = Regex("""(?<!\\)'""")
            assertFalse("unescaped apostrophe in raw copy XML", rawApostrophe.containsMatchIn(resources.raw))
            assertFalse("use \\' rather than &apos;", resources.raw.contains("&apos;"))
            resources.strings.forEach { (name, value) ->
                assertTrue("$name must not be blank", value.isNotBlank())
            }
            resources.plurals.forEach { (name, items) ->
                items.forEach { (quantity, value) ->
                    assertTrue("$name[$quantity] must not be blank", value.isNotBlank())
                }
            }
        }
        reusedLegacyKeys.forEach { name ->
            assertTrue("$name English legacy value must not be blank", englishLegacy.strings.getValue(name).isNotBlank())
            assertTrue("$name zh-rCN legacy value must not be blank", chineseLegacy.strings.getValue(name).isNotBlank())
        }
    }

    @Test
    fun placeholdersMatchAcrossLocalesAndWithinPlurals() {
        val pattern = Regex("""%(\d+)\$[a-z]""")
        fun placeholders(text: String): List<String> = pattern.findAll(text).map { it.value }.toList()

        english.strings.forEach { (name, value) ->
            assertEquals(
                "placeholder set for $name",
                placeholders(value),
                placeholders(chinese.strings.getValue(name)),
            )
        }
        english.plurals.forEach { (name, items) ->
            val zhItems = chinese.plurals.getValue(name)
            items.forEach { (quantity, value) ->
                val found = placeholders(value)
                assertEquals("$name[$quantity] zh-rCN placeholders", found, placeholders(zhItems.getValue(quantity)))
                assertEquals("$name[$quantity] quantity placeholders must agree", found, placeholders(items.getValue("other")))
            }
            zhItems.forEach { (quantity, value) ->
                assertEquals("zh-rCN $name[$quantity] placeholders", placeholders(items.getValue("one")), placeholders(value))
            }
        }
        reusedLegacyKeys.forEach { name ->
            assertEquals(
                "placeholder set for reused feature resource $name",
                placeholders(englishLegacy.strings.getValue(name)),
                placeholders(chineseLegacy.strings.getValue(name)),
            )
        }
        assertTrue(
            english.strings.filterValues { it.contains('%') }.keys.containsAll(
                setOf(
                "tee_copy_summary_consistent_with_indicator",
                "tee_copy_summary_with_verdict",
                "tee_copy_template",
                "tee_copy_failure_http",
                "tee_copy_val_list_pair",
                "tee_copy_val_versions",
                "tee_copy_val_chain_layout",
                "tee_copy_ind_rkp_verified_boot_body",
                "tee_copy_ind_oversized_challenge_accepted_body",
                ),
            ),
        )
        assertEquals(
            listOf("%1\$s", "%2\$s", "%3\$s", "%4\$s"),
            placeholders(english.strings.getValue("tee_copy_template")),
        )
        assertEquals(
            listOf("%1\$s", "%2\$s"),
            placeholders(english.strings.getValue("tee_copy_summary_with_verdict")),
        )
        assertEquals(english.plurals.keys, english.plurals.filterValues { items ->
            items.values.any { it.contains('%') }
        }.keys)
    }

    @Test
    fun onlyDefaultAndSimplifiedChineseCarryCopyResources() {
        var root: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (root != null && !File(root, "settings.gradle.kts").isFile) root = root.parentFile
        val res = File(requireNotNull(root), "feature/tee/ui/src/main/res")
        val locales = res.listFiles().orEmpty().filter { it.isDirectory && it.name.startsWith("values") }
            .filter { directory ->
                directory.listFiles().orEmpty().any { file ->
                    file.isFile && file.name.startsWith("copy") && file.name.endsWith(".xml")
                }
            }
            .map { it.name }.toSet()
        assertEquals(setOf("values", "values-zh-rCN"), locales)
    }

    private fun parse(file: File): ParsedResources {
        val factory = DocumentBuilderFactory.newInstance()
        factory.isNamespaceAware = false
        val document = factory.newDocumentBuilder().parse(file)
        val strings = linkedMapOf<String, String>()
        val plurals = linkedMapOf<String, Map<String, String>>()
        val nodes = document.documentElement.childNodes
        for (index in 0 until nodes.length) {
            val element = nodes.item(index) as? Element ?: continue
            val name = element.getAttribute("name")
            when (element.tagName) {
                "string" -> assertNull("duplicate string $name", strings.put(name, element.textContent))
                "plurals" -> {
                    val items = linkedMapOf<String, String>()
                    val children = element.childNodes
                    for (childIndex in 0 until children.length) {
                        val item = children.item(childIndex) as? Element ?: continue
                        assertEquals("plurals $name item", "item", item.tagName)
                        val quantity = item.getAttribute("quantity")
                        assertNull("duplicate $name[$quantity]", items.put(quantity, item.textContent))
                    }
                    assertNull("duplicate plural $name", plurals.put(name, items))
                }
                else -> error("unexpected resource element ${element.tagName}")
            }
        }
        return ParsedResources(strings, plurals, file.readText())
    }

    private fun parseCopyResources(valuesDirectory: String): ParsedResources {
        var base: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        var directory: File? = null
        while (base != null) {
            val candidate = File(base, "feature/tee/ui/src/main/res/$valuesDirectory")
            if (candidate.isDirectory) {
                directory = candidate
                break
            }
            base = base.parentFile
        }
        val files = requireNotNull(directory).listFiles().orEmpty()
            .filter { it.isFile && it.name.startsWith("copy") && it.name.endsWith(".xml") }
            .sortedBy { it.name }
        require(files.isNotEmpty()) { "no copy resources for $valuesDirectory" }
        val strings = linkedMapOf<String, String>()
        val plurals = linkedMapOf<String, Map<String, String>>()
        val raw = StringBuilder()
        files.forEach { file ->
            val parsed = parse(file)
            parsed.strings.forEach { (name, value) ->
                assertNull("duplicate string $name for $valuesDirectory", strings.put(name, value))
            }
            parsed.plurals.forEach { (name, items) ->
                assertNull("duplicate plural $name for $valuesDirectory", plurals.put(name, items))
            }
            raw.append(parsed.raw).append('\n')
        }
        return ParsedResources(strings, plurals, raw.toString())
    }

    private fun legacyResourceFile(valuesDirectory: String): File {
        var base: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (base != null) {
            val candidate = File(base, "feature/tee/ui/src/main/res/$valuesDirectory/strings.xml")
            if (candidate.isFile) return candidate
            base = base.parentFile
        }
        error("strings.xml not found for $valuesDirectory")
    }
}
