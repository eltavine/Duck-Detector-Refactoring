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

package com.eltavine.duckdetector.features.artruntime.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.artruntime.presentation.copy.ArtRuntimeCopyKey
import com.eltavine.duckdetector.features.artruntime.ui.R
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

class ArtRuntimeCopyCatalogTest {
    @Test
    fun `catalog exhaustively binds every copy key to its own feature resource`() {
        assertEquals(ArtRuntimeCopyKey.entries.toSet(), ArtRuntimeCopyCatalog.keys)
        assertEquals(ArtRuntimeCopyKey.entries.size, ArtRuntimeCopyCatalog.size)
        val textIds = mutableListOf<Int>()
        val pluralIds = mutableListOf<Int>()
        for (key in ArtRuntimeCopyKey.entries) {
            val entry = ArtRuntimeCopyCatalog[key]
            assertNotNull("Missing copy binding for $key", entry)
            val name = resourceName(key)
            if (key in PLURAL_KEYS) {
                assertTrue("$key must bind to an Android plurals resource", entry is CopyEntry.Plural)
                val id = (entry as CopyEntry.Plural).resourceId
                assertTrue("$key must have a nonzero plural resource id", id != 0)
                assertEquals(id, R.plurals::class.java.getField(name).getInt(null))
                pluralIds += id
            } else {
                assertTrue("$key must bind to an Android string resource", entry is CopyEntry.Text)
                val id = (entry as CopyEntry.Text).resourceId
                assertTrue("$key must have a nonzero string resource id", id != 0)
                assertEquals(id, R.string::class.java.getField(name).getInt(null))
                textIds += id
            }
        }
        assertEquals(textIds.size, textIds.toSet().size)
        assertEquals(pluralIds.size, pluralIds.toSet().size)
        assertEquals(91, textIds.size)
        assertEquals(2, pluralIds.size)
        assertEquals(93, textIds.size + pluralIds.size)
    }

    @Test
    fun `default and simplified Chinese define exactly the same all-key resource split`() {
        val expectedStrings = ArtRuntimeCopyKey.entries
            .filterNot { it in PLURAL_KEYS }
            .map(::resourceName)
            .toSet()
        val expectedPlurals = PLURAL_KEYS.map(::resourceName).toSet()
        for (locale in listOf("values", "values-zh-rCN")) {
            assertEquals("$locale string keys", expectedStrings, copyStrings(locale).keys)
            assertEquals("$locale plural keys", expectedPlurals, copyPluralItems(locale).keys)
        }
    }

    @Test
    fun `English and simplified Chinese resources have nonblank values and exact positional placeholders`() {
        for (locale in listOf("values", "values-zh-rCN")) {
            val strings = copyStrings(locale)
            for (key in ArtRuntimeCopyKey.entries.filterNot { it in PLURAL_KEYS }) {
                val name = resourceName(key)
                val value = strings.getValue(name)
                assertTrue("$locale/$name must not be blank", value.isNotBlank())
                assertEquals(
                    "$locale/$name placeholder positions",
                    expectedTokens(EXPECTED_ARITY[key] ?: 0),
                    placeholders(name, value),
                )
            }

            val plurals = copyPluralItems(locale)
            for (key in PLURAL_KEYS) {
                val name = resourceName(key)
                val items = plurals.getValue(name)
                val quantities = if (locale == "values") setOf("one", "other") else setOf("other")
                assertEquals("$locale/$name plural quantities", quantities, items.keys)
                for ((quantity, value) in items) {
                    assertTrue("$locale/$name/$quantity must not be blank", value.isNotBlank())
                    assertEquals(
                        "$locale/$name/$quantity placeholder positions",
                        expectedTokens(EXPECTED_ARITY.getValue(key)),
                        placeholders("$name/$quantity", value),
                    )
                }
            }
        }
    }

    @Test
    fun `reused traditional Chinese translations remain limited to exact legacy keys and placeholders`() {
        val default = copyStrings("values")
        val traditional = copyStrings("values-zh-rTW")
        val expectedNames = ArtRuntimeCopyKey.entries
            .filterNot { it in PLURAL_KEYS }
            .map(::resourceName)
            .toSet()

        assertEquals(14, traditional.size)
        assertTrue("zh-rTW must only reuse existing matching keys", expectedNames.containsAll(traditional.keys))
        assertTrue("zh-rTW must not invent plural translations", copyPluralItems("values-zh-rTW").isEmpty())
        for ((name, value) in traditional) {
            assertTrue("zh-rTW/$name must not be blank", value.isNotBlank())
            assertEquals(
                "zh-rTW/$name placeholder positions",
                placeholders(name, default.getValue(name)),
                placeholders(name, value),
            )
        }
    }

    private fun resourceName(key: ArtRuntimeCopyKey): String =
        "artruntime_copy_${key.name.lowercase()}"

    private fun expectedTokens(arity: Int): List<String> = (1..arity).map { "%$it\$s" }

    private fun placeholders(name: String, value: String): List<String> {
        val found = FORMAT.findAll(value).map { it.value }.toList()
        val remainder = FORMAT.replace(value, "")
        assertFalse("$name contains an unpositioned or unsupported format specifier", remainder.contains('%'))
        return found
    }

    private fun copyStrings(locale: String): Map<String, String> {
        val result = linkedMapOf<String, String>()
        val elements = resourceFile(locale).documentElement.getElementsByTagName("string")
        for (index in 0 until elements.length) {
            val element = elements.item(index) as Element
            val name = element.getAttribute("name")
            if (!name.startsWith(COPY_PREFIX)) continue
            assertFalse("Duplicate string resource $name in $locale", result.containsKey(name))
            result[name] = androidText(element.textContent)
        }
        return result
    }

    private fun copyPluralItems(locale: String): Map<String, Map<String, String>> {
        val result = linkedMapOf<String, Map<String, String>>()
        val elements = resourceFile(locale).documentElement.getElementsByTagName("plurals")
        for (index in 0 until elements.length) {
            val plural = elements.item(index) as Element
            val name = plural.getAttribute("name")
            if (!name.startsWith(COPY_PREFIX)) continue
            val items = linkedMapOf<String, String>()
            val children = plural.childNodes
            for (childIndex in 0 until children.length) {
                val item = children.item(childIndex) as? Element ?: continue
                if (item.tagName != "item") continue
                val quantity = item.getAttribute("quantity")
                assertFalse("Duplicate plural item $name/$quantity in $locale", items.containsKey(quantity))
                items[quantity] = androidText(item.textContent)
            }
            result[name] = items
        }
        return result
    }

    private fun resourceFile(locale: String): File {
        var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val relativePaths = listOf(
            "src/main/res/$locale/strings.xml",
            "ui/src/main/res/$locale/strings.xml",
            "feature/artruntime/ui/src/main/res/$locale/strings.xml",
        )
        while (directory != null) {
            for (relative in relativePaths) {
                val candidate = File(directory, relative)
                if (candidate.isFile) return candidate
            }
            directory = directory.parentFile
        }
        error("Cannot locate artruntime $locale strings.xml from ${System.getProperty("user.dir")}")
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
            decoded.append(
                when (val escaped = raw[index++]) {
                    'n' -> '\n'
                    't' -> '\t'
                    else -> escaped
                },
            )
        }
        return decoded.toString()
    }

    private val File.documentElement: Element
        get() = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = false
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        }.newDocumentBuilder().parse(this).documentElement

    private companion object {
        const val COPY_PREFIX = "artruntime_copy_"
        val FORMAT = Regex("""%(\d+)\$[a-z]""")
        val PLURAL_KEYS = setOf(ArtRuntimeCopyKey.VERDICT_DANGER, ArtRuntimeCopyKey.SIGNAL_AGENT_VALUE)
        val EXPECTED_ARITY = mapOf(
            ArtRuntimeCopyKey.SUBTITLE_READY to 2,
            ArtRuntimeCopyKey.VERDICT_DANGER to 1,
            ArtRuntimeCopyKey.VALUE_HOOKED to 1,
            ArtRuntimeCopyKey.VALUE_METHOD_RATIO to 2,
            ArtRuntimeCopyKey.VALUE_PARTIAL to 1,
            ArtRuntimeCopyKey.VALUE_UNREADABLE_TASKS to 2,
            ArtRuntimeCopyKey.VALUE_THREADS_WITH_UNREADABLE to 2,
            ArtRuntimeCopyKey.VALUE_NATIVE_FLAGGED to 1,
            ArtRuntimeCopyKey.VALUE_CLEAN_COUNT to 1,
            ArtRuntimeCopyKey.VALUE_COUNT to 1,
            ArtRuntimeCopyKey.VALUE_AUDITED_PARTIAL to 2,
            ArtRuntimeCopyKey.SIGNAL_METHOD_NATIVE_DETAIL to 2,
            ArtRuntimeCopyKey.SIGNAL_TRACER_VALUE to 1,
            ArtRuntimeCopyKey.SIGNAL_TRACER_DETAIL to 1,
            ArtRuntimeCopyKey.SIGNAL_JDWP_DETAIL to 3,
            ArtRuntimeCopyKey.SIGNAL_AGENT_LABEL to 1,
            ArtRuntimeCopyKey.SIGNAL_AGENT_VALUE to 1,
            ArtRuntimeCopyKey.SIGNAL_AGENT_DETAIL to 2,
            ArtRuntimeCopyKey.SIGNAL_GLIB_VALUE to 2,
            ArtRuntimeCopyKey.INSPECTOR_ACTION to 1,
        )
    }
}
