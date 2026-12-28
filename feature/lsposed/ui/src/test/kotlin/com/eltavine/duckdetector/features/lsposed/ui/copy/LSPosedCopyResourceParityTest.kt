/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.lsposed.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyId
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedRuntimeCopyKey
import com.eltavine.duckdetector.features.lsposed.presentation.copy.LSPosedUiCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class LSPosedCopyResourceParityTest {

    private data class LocaleResources(
        val strings: Map<String, String>,
        val plurals: Map<String, Map<String, String>>,
    )

    private val placeholder = Regex("""%(?:\d+\$)?[sd]""")
    private val unescapedApostrophe = Regex("""(?<!\\)'""")
    private val han = Regex("""[\u3400-\u9fff]""")

    /** The Chinese file intentionally leaves product and technical tokens untranslated. */
    private val technicalOnlyZhNames = setOf(
        "title",
        "subtitle_separator",
        "metric_art_classlinker",
        "scan_art_loaders",
        "scan_heap_fraction",
        "ml_art_classloaders",
        "sl_libxposed_api",
        "sl_policy_execmem",
        "sl_policy_magisk",
        "rt_startup_detail",
        "rt_startup_signal_value",
        "rt_heap_label_phase",
        "rt_timing_target",
        "rt_timing_targets",
        "rt_zygote_detail_combined",
        "rt_dirty_notes",
        "rt_dirty_failure",
        "rt_dirty_notes_block",
        "rt_dirty_append",
    )

    @Test
    fun `both locales cover exactly the bound string and plural keys`() {
        val en = load("values")
        val zh = load("values-zh-rCN")
        val expectedStrings = mutableSetOf<String>()
        val expectedPlurals = mutableSetOf<String>()
        val domainKeys: List<LSPosedCopyId> = LSPosedCopyKey.entries + LSPosedRuntimeCopyKey.entries
        domainKeys.forEach { key ->
            val uiKey = LSPosedUiCopyKey(key)
            when (LSPosedCopyCatalog[uiKey]) {
                is CopyEntry.Text -> expectedStrings += uiKey.resourceName
                is CopyEntry.Plural -> expectedPlurals += uiKey.resourceName
                else -> error("Unexpected copy entry for $uiKey")
            }
        }

        assertEquals(248 + LSPosedRuntimeCopyKey.entries.size, expectedStrings.size)
        assertEquals(21, expectedPlurals.size)
        assertEquals(expectedStrings, en.strings.keys)
        assertEquals(expectedStrings, zh.strings.keys)
        assertEquals(expectedPlurals, en.plurals.keys)
        assertEquals(expectedPlurals, zh.plurals.keys)
        assertEquals(expectedStrings.size + expectedPlurals.size, domainKeys.size)
        assertEquals(88, LSPosedRuntimeCopyKey.entries.size)
        assertTrue(expectedStrings.filter { it.startsWith("lsposed_copy_rt_") }.size == LSPosedRuntimeCopyKey.entries.size)
    }

    @Test
    fun `plural quantities are one and other with aligned placeholders`() {
        val en = load("values")
        val zh = load("values-zh-rCN")
        en.plurals.forEach { (name, quantities) ->
            assertEquals(name, setOf("one", "other"), quantities.keys)
            assertEquals(name, setOf("one", "other"), zh.plurals.getValue(name).keys)
            val onePlaceholders = placeholders(quantities.getValue("one"))
            val otherPlaceholders = placeholders(quantities.getValue("other"))
            assertEquals("$name one/other", onePlaceholders, otherPlaceholders)
            assertEquals("$name zh one", otherPlaceholders, placeholders(zh.plurals.getValue(name).getValue("one")))
            assertEquals("$name zh other", otherPlaceholders, placeholders(zh.plurals.getValue(name).getValue("other")))
        }
    }

    @Test
    fun `english and simplified chinese placeholders match for every message`() {
        val en = load("values")
        val zh = load("values-zh-rCN")
        (en.strings.keys + en.plurals.keys).forEach { name ->
            val enTexts = en.strings[name]?.let(::listOf)
                ?: en.plurals.getValue(name).values.toList()
            val zhTexts = zh.strings[name]?.let(::listOf)
                ?: zh.plurals.getValue(name).values.toList()
            assertEquals(name, enTexts.sumOf { placeholders(it).size }, zhTexts.sumOf { placeholders(it).size })
            zhTexts.zip(enTexts).forEach { (zhText, enText) ->
                assertEquals(name, placeholders(enText), placeholders(zhText))
            }
        }
    }

    @Test
    fun `chinese copy is human readable simplified chinese and escapes apostrophes`() {
        val en = load("values")
        val zh = load("values-zh-rCN")
        val decodedZh = zh.strings.mapValues { decodeAndroid(it.value) } +
            zh.plurals.flatMap { (name, quantities) ->
                quantities.map { (quantity, raw) -> "$name#$quantity" to decodeAndroid(raw) }
            }
        decodedZh.forEach { (name, text) ->
            assertTrue("$name must not be blank", text.isNotBlank())
            val baseName = name.removePrefix("lsposed_copy_").substringBefore('#')
            if (baseName !in technicalOnlyZhNames) {
                assertTrue("$name must contain Chinese: $text", han.containsMatchIn(text))
            }
        }
        zh.strings.forEach { (name, raw) ->
            assertFalse("$name has an unescaped apostrophe", unescapedApostrophe.containsMatchIn(raw))
        }
        zh.plurals.forEach { (name, quantities) ->
            quantities.forEach { (quantity, raw) ->
                assertFalse("$name#$quantity has an unescaped apostrophe", unescapedApostrophe.containsMatchIn(raw))
            }
        }
        en.strings.forEach { (name, raw) ->
            assertFalse("$name has an unescaped apostrophe", unescapedApostrophe.containsMatchIn(raw))
        }
    }

    @Test
    fun `android escape decoder handles quotes apostrophes newline unicode and backslash`() {
        assertEquals(
            "It's 100% \"ready\"\n\u4e2d\\x",
            decodeAndroid("""It\'s 100% \"ready\"\n\u4e2d\\x"""),
        )
        assertEquals("value %1\$s / %2\$d", decodeAndroid("value %1\$s / %2\$d"))
    }

    private fun placeholders(text: String): List<String> = placeholder.findAll(text).map { it.value }.sorted().toList()

    private fun load(locale: String): LocaleResources {
        val strings = linkedMapOf<String, String>()
        val plurals = linkedMapOf<String, Map<String, String>>()
        listOf("strings.xml", "plurals.xml", "runtime_strings.xml").forEach { fileName ->
            val file = locateResources().resolve("$locale/$fileName")
            assertTrue("missing ${file.path}", file.isFile)
            val document = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
            val children = document.documentElement.childNodes
            for (i in 0 until children.length) {
                val element = children.item(i) as? Element ?: continue
                when (element.tagName) {
                    "string" -> {
                        val name = element.getAttribute("name")
                        assertTrue("duplicate string $name", strings.put(name, element.textContent) == null)
                    }
                    "plurals" -> {
                        val quantities = linkedMapOf<String, String>()
                        val items = element.childNodes
                        for (j in 0 until items.length) {
                            val item = items.item(j) as? Element ?: continue
                            if (item.tagName == "item") {
                                val quantity = item.getAttribute("quantity")
                                assertTrue("duplicate quantity $quantity", quantities.put(quantity, item.textContent) == null)
                            }
                        }
                        val name = element.getAttribute("name")
                        assertTrue("duplicate plural $name", plurals.put(name, quantities) == null)
                    }
                }
            }
        }
        return LocaleResources(strings, plurals)
    }

    private fun locateResources(): File {
        var current: File? = File("").absoluteFile
        while (current != null) {
            val direct = File(current, "src/main/res")
            if (File(direct, "values/strings.xml").isFile) return direct
            val nested = File(current, "feature/lsposed/ui/src/main/res")
            if (File(nested, "values/strings.xml").isFile) return nested
            current = current.parentFile
        }
        error("Cannot locate feature/lsposed/ui resources from ${File("").absolutePath}")
    }

    /** Decode aapt's string escaping without using Android resources, so raw XML is audited too. */
    private fun decodeAndroid(raw: String): String {
        val out = StringBuilder(raw.length)
        var index = 0
        while (index < raw.length) {
            val ch = raw[index]
            if (ch == '\\' && index + 1 < raw.length) {
                when (val escaped = raw[index + 1]) {
                    'n' -> out.append('\n')
                    't' -> out.append('\t')
                    'r' -> out.append('\r')
                    'u' -> {
                        require(index + 5 < raw.length) { "Truncated unicode escape in $raw" }
                        out.append(raw.substring(index + 2, index + 6).toInt(16).toChar())
                        index += 4
                    }
                    else -> out.append(escaped)
                }
                index += 2
            } else {
                out.append(ch)
                index += 1
            }
        }
        return out.toString()
    }
}
