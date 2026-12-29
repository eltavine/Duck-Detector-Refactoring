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

import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryNativeCopyKey
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

class MemoryNativeCopyResourcesTest {

    @Test
    fun `every native key has one catalog binding and a matching resource name`() {
        val bindings = BINDING.findAll(catalogSource()).associate { match ->
            match.groupValues[1] to match.groupValues[2]
        }
        val expected = MemoryNativeCopyKey.entries.associate { it.name to resourceName(it) }

        assertEquals(272, MemoryNativeCopyKey.entries.size)
        assertEquals(expected, bindings)
        assertEquals(MemoryNativeCopyKey.entries.toSet(), MemoryNativeCopyCatalog.keys)
        MemoryNativeCopyKey.entries.forEach { key ->
            assertTrue("$key must bind a text resource", MemoryNativeCopyCatalog[key] != null)
        }
    }

    @Test
    fun `English and simplified Chinese resources cover every key with exact matching placeholders`() {
        val english = parse("values")
        val chinese = parse("values-zh-rCN")
        val expected = MemoryNativeCopyKey.entries.map(::resourceName).toSet()
        assertEquals(expected, english.keys)
        assertEquals(expected, chinese.keys)

        for (name in expected) {
            val en = english.getValue(name)
            val zh = chinese.getValue(name)
            assertTrue("$name English must not be blank", en.isNotBlank())
            assertTrue("$name Chinese must not be blank", zh.isNotBlank())
            val positions = assertPlaceholders("values/$name", en)
            assertEquals("values-zh-rCN/$name placeholder positions", positions, assertPlaceholders("values-zh-rCN/$name", zh))
            val zhWithoutPlaceholders = FORMAT.replace(zh, "")
            val hasUntranslatedLatinText = zhWithoutPlaceholders.any { it in 'a'..'z' || it in 'A'..'Z' }
            assertTrue(
                "$name Chinese should contain CJK text, be an identical technical literal, or contain only layout punctuation",
                zh.any { it in '\u4e00'..'\u9fff' } || zh.lowercase() == en.lowercase() || !hasUntranslatedLatinText,
            )
        }
    }

    @Test
    fun `native resources are plain strings without unescaped apostrophes or stray percent signs`() {
        for (locale in listOf("values", "values-zh-rCN")) {
            val raw = resourceFile(locale).readText()
            Regex(""">([^<>]*)<""").findAll(raw).forEach { match ->
                val text = match.groupValues[1]
                assertFalse("$locale contains an unescaped apostrophe in: $text", hasUnescapedApostrophe(text))
            }
            parse(locale).values.forEach { value ->
                assertFalse("$locale has a stray percent: $value", FORMAT.replace(value, "").contains('%'))
            }
        }
    }

    private fun assertPlaceholders(name: String, value: String): List<String> {
        val positions = FORMAT.findAll(value).map { it.value }.toList()
        assertEquals(name, positions.indices.map { "%${it + 1}\$s" }, positions)
        assertFalse("$name contains a stray percent in: $value", FORMAT.replace(value, "").contains('%'))
        return positions
    }

    private fun hasUnescapedApostrophe(text: String): Boolean {
        var index = 0
        while (index < text.length) {
            val char = text[index++]
            if (char == '\\') {
                index++
            } else if (char == '\'') {
                return true
            }
        }
        return false
    }

    private fun parse(locale: String): Map<String, String> {
        val result = linkedMapOf<String, String>()
        val elements = resourceFile(locale).documentElement.getElementsByTagName("string")
        for (index in 0 until elements.length) {
            val element = elements.item(index) as Element
            val name = element.getAttribute("name")
            assertTrue("Duplicate resource $name in $locale", result.put(name, element.textContent) == null)
        }
        return result
    }

    private fun resourceName(key: MemoryNativeCopyKey): String =
        "memory_native_copy_${key.name.lowercase()}"

    private fun catalogSource(): String {
        var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val relativePaths = listOf(
            "src/main/kotlin/com/eltavine/duckdetector/features/memory/ui/copy/MemoryNativeCopyCatalog.kt",
            "feature/memory/ui/src/main/kotlin/com/eltavine/duckdetector/features/memory/ui/copy/MemoryNativeCopyCatalog.kt",
        )
        while (directory != null) {
            relativePaths.forEach { relative ->
                File(directory, relative).takeIf(File::isFile)?.let { return it.readText() }
            }
            directory = directory.parentFile
        }
        error("Cannot locate MemoryNativeCopyCatalog.kt from ${System.getProperty("user.dir")}")
    }

    private fun resourceFile(locale: String): File {
        var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val relativePaths = listOf(
            "src/main/res/$locale/memory_native_copy.xml",
            "feature/memory/ui/src/main/res/$locale/memory_native_copy.xml",
        )
        while (directory != null) {
            relativePaths.forEach { relative ->
                File(directory, relative).takeIf(File::isFile)?.let { return it }
            }
            directory = directory.parentFile
        }
        error("Cannot locate memory $locale memory_native_copy.xml from ${System.getProperty("user.dir")}")
    }

    private val File.documentElement: Element
        get() = DocumentBuilderFactory.newInstance().apply {
            isNamespaceAware = false
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        }.newDocumentBuilder().parse(this).documentElement

    private companion object {
        val BINDING = Regex(
            """MemoryNativeCopyKey\.([A-Z0-9_]+)\s*->\s*CopyEntry\.Text\(\s*R\.string\.([a-z0-9_]+)\s*\)""",
        )
        val FORMAT = Regex("""%(\d+)\${'$'}s""")
    }
}
