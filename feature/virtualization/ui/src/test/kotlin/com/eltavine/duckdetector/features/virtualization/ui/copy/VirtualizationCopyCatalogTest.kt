/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.eltavine.duckdetector.features.virtualization.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.virtualization.presentation.copy.VirtualizationCopyKey
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

class VirtualizationCopyCatalogTest {
    @Test
    fun `catalog exhaustively binds every copy key to its own feature resource`() {
        assertEquals(VirtualizationCopyKey.entries.toSet(), VirtualizationCopyCatalog.keys)
        assertEquals(VirtualizationCopyKey.entries.size, VirtualizationCopyCatalog.size)
        val textIds = mutableListOf<Int>()
        val pluralIds = mutableListOf<Int>()
        for (key in VirtualizationCopyKey.entries) {
            val entry = VirtualizationCopyCatalog[key]
            assertNotNull("Missing copy binding for $key", entry)
            if (key in PLURAL_KEYS) {
                assertTrue("$key must bind to an Android plurals resource", entry is CopyEntry.Plural)
                val id = (entry as CopyEntry.Plural).resourceId
                assertTrue("$key must have a nonzero plural resource id", id != 0)
                pluralIds += id
            } else {
                assertTrue("$key must bind to an Android string resource", entry is CopyEntry.Text)
                val id = (entry as CopyEntry.Text).resourceId
                assertTrue("$key must have a nonzero string resource id", id != 0)
                textIds += id
            }
        }
        assertEquals(textIds.size, textIds.toSet().size)
        assertEquals(pluralIds.size, pluralIds.toSet().size)
        assertEquals(254, textIds.size)
        assertEquals(12, pluralIds.size)
        assertEquals(266, textIds.size + pluralIds.size)
    }

    @Test
    fun `default and simplified Chinese define exactly the same all-key resource split`() {
        val expectedStrings = VirtualizationCopyKey.entries
            .filterNot { it in PLURAL_KEYS }
            .map(::resourceName)
            .toSet()
        val expectedPlurals = PLURAL_KEYS.map(::resourceName).toSet()
        for (locale in CORE_LOCALES) {
            assertEquals("$locale string keys", expectedStrings, copyStrings(locale).keys)
            assertEquals("$locale plural keys", expectedPlurals, copyPluralItems(locale).keys)
        }
    }

    @Test
    fun `English and simplified Chinese resources have nonblank values and exact positional placeholders`() {
        for (locale in CORE_LOCALES) {
            val strings = copyStrings(locale)
            for (key in VirtualizationCopyKey.entries.filterNot { it in PLURAL_KEYS }) {
                val name = resourceName(key)
                val value = strings.getValue(name)
                assertTrue("$locale/$name must not be blank", value.isNotBlank())
                assertEquals(
                    "$locale/$name placeholder positions",
                    expectedTokens(key),
                    placeholders(name, value),
                )
            }

            val plurals = copyPluralItems(locale)
            for (key in PLURAL_KEYS) {
                val name = resourceName(key)
                val items = plurals.getValue(name)
                assertEquals("$locale/$name plural quantities", setOf("one", "other"), items.keys)
                for ((quantity, value) in items) {
                    assertTrue("$locale/$name/$quantity must not be blank", value.isNotBlank())
                    assertEquals(
                        "$locale/$name/$quantity placeholder positions",
                        expectedTokens(key),
                        placeholders("$name/$quantity", value),
                    )
                }
            }
        }
    }

    @Test
    fun `reused section translations stay limited to matching legacy keys and placeholders`() {
        val default = copyStrings("values")
        val reusedNames = VirtualizationCopyKey.entries
            .filter { it.name.startsWith("SECTION_") }
            .map(::resourceName)
            .toSet()
        assertEquals(9, reusedNames.size)
        for (locale in LOCALIZED_LOCALES) {
            val localized = copyStrings(locale)
            assertTrue("$locale must only contain reused matching section keys", reusedNames.containsAll(localized.keys))
            assertTrue("$locale must not invent plural translations", copyPluralItems(locale).isEmpty())
            for ((name, value) in localized) {
                assertTrue("$locale/$name must not be blank", value.isNotBlank())
                assertEquals(
                    "$locale/$name placeholder positions",
                    placeholders(name, default.getValue(name)),
                    placeholders(name, value),
                )
            }
        }
    }

    private fun resourceName(key: VirtualizationCopyKey): String =
        "virtualization_copy_${key.name.lowercase()}"

    private fun expectedTokens(key: VirtualizationCopyKey): List<String> {
        val arity = EXPECTED_ARITY[key] ?: 0
        if (arity == 0) return emptyList()
        return (1..arity).map { position -> "%$position\$s" }
    }

    private fun placeholders(name: String, value: String): List<String> {
        val found = FORMAT.findAll(value).map { it.value }.toList()
        val remainder = FORMAT.replace(value, "")
        assertFalse("$name contains an unpositioned or unsupported format specifier", remainder.contains('%'))
        return found.sorted()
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
            "feature/virtualization/ui/src/main/res/$locale/strings.xml",
        )
        while (directory != null) {
            for (relative in relativePaths) {
                val candidate = File(directory, relative)
                if (candidate.isFile) return candidate
            }
            directory = directory.parentFile
        }
        error("Cannot locate virtualization $locale strings.xml from ${System.getProperty("user.dir")}")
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
        const val COPY_PREFIX = "virtualization_copy_"
        val CORE_LOCALES = listOf("values", "values-zh-rCN")
        val LOCALIZED_LOCALES = listOf(
            "values-ar", "values-ja", "values-ko", "values-pt-rBR",
            "values-th", "values-uk", "values-vi", "values-zh-rTW",
        )
        val FORMAT = Regex("""%(\d+)\$[a-z]""")
        val PLURAL_KEYS = setOf(
            VirtualizationCopyKey.SUBTITLE_SUFFIX_TRAPS,
            VirtualizationCopyKey.SUBTITLE_SUFFIX_HOST_APPS,
            VirtualizationCopyKey.VERDICT_DANGER,
            VirtualizationCopyKey.VERDICT_WARNING,
            VirtualizationCopyKey.VERDICT_HOST_ONLY,
            VirtualizationCopyKey.VALUE_HIT_COUNT,
            VirtualizationCopyKey.METHOD_SUMMARY_HITS,
            VirtualizationCopyKey.METHOD_SUMMARY_INFO_HITS,
            VirtualizationCopyKey.METHOD_SUMMARY_DRIFT_HITS,
            VirtualizationCopyKey.METHOD_SUMMARY_CORROBORATING_APPS,
            VirtualizationCopyKey.METHOD_SUMMARY_SUSPICIOUS_TRAPS,
            VirtualizationCopyKey.METHOD_SUMMARY_SUSPICIOUS_SYSCALLS,
        )
        val EXPECTED_ARITY = mapOf(
            VirtualizationCopyKey.SUBTITLE_READY to 3,
            VirtualizationCopyKey.SUBTITLE_SUFFIX_DEX to 1,
            VirtualizationCopyKey.SUBTITLE_SUFFIX_UID to 1,
            VirtualizationCopyKey.VALUE_COUNT to 1,
            VirtualizationCopyKey.IMPACT_SIGNAL_DETAIL to 2,
            VirtualizationCopyKey.METHOD_PROPERTIES_DETAIL_FAILURE to 1,
            VirtualizationCopyKey.METHOD_PROPERTIES_DETAIL_SERVICES to 1,
            VirtualizationCopyKey.METHOD_DEX_DETAIL_ENTRIES to 2,
            VirtualizationCopyKey.SIGNAL_PRELOAD_FORMAT to 1,
            VirtualizationCopyKey.SIGNAL_PRELOAD_DETAIL to 1,
            VirtualizationCopyKey.SIGNAL_ATTEMPTS_FORMAT to 2,
            VirtualizationCopyKey.SIGNAL_LABEL_SACRIFICIAL_FORMAT to 1,
            VirtualizationCopyKey.SIGNAL_DEX_MISSING_FROM_CLASSLOADER to 1,
            VirtualizationCopyKey.SIGNAL_DEX_UNEXPECTED_CLASSPATH to 1,
            VirtualizationCopyKey.SIGNAL_UID_NAME_UNAVAILABLE_DETAIL to 1,
            VirtualizationCopyKey.SIGNAL_PROCESS_IDENTITY_DETAIL to 1,
            VirtualizationCopyKey.SIGNAL_BUILD_STRONG_TOKEN_DETAIL to 3,
            VirtualizationCopyKey.SIGNAL_BUILD_WEAK_TOKEN_DETAIL to 1,
            VirtualizationCopyKey.SIGNAL_ABI_SURFACE_DETAIL to 2,
            VirtualizationCopyKey.SIGNAL_EMULATOR_DEVICE_NODE_DETAIL to 1,
            VirtualizationCopyKey.HOST_METHOD_DETAIL_FORMAT to 2,
            VirtualizationCopyKey.HOST_ISSUE_INVENTORY_UNAVAILABLE to 1,
            VirtualizationCopyKey.CONSISTENCY_ANCHOR_DRIFT_FORMAT to 1,
            VirtualizationCopyKey.CONSISTENCY_NAMESPACE_DRIFT_FORMAT to 1,
            VirtualizationCopyKey.CONSISTENCY_ARTIFACT_ONLY_MAIN to 1,
            VirtualizationCopyKey.CONSISTENCY_ARTIFACT_ONLY_HELPER to 1,
            VirtualizationCopyKey.CONSISTENCY_RESIDUE_DETAIL to 4,
            VirtualizationCopyKey.REFERENCE_AVF to 1,
            VirtualizationCopyKey.REFERENCE_EMULATOR to 1,
            VirtualizationCopyKey.REFERENCE_PROPERTY_CONTEXTS to 1,
            VirtualizationCopyKey.REFERENCE_LINE to 1,
            VirtualizationCopyKey.JOIN_INLINE to 2,
            VirtualizationCopyKey.JOIN_LINES to 2,
            VirtualizationCopyKey.JOIN_BLOCKS to 2,
            VirtualizationCopyKey.JOIN_COMMA to 2,
            VirtualizationCopyKey.METHOD_HELPER_PROFILE_MISMATCH to 2,
            VirtualizationCopyKey.METHOD_HELPER_BINDER_CALL_FAILED_WITH_DETAIL to 1,
            VirtualizationCopyKey.HONEYPOT_TIMING_ATTEMPT_UNAVAILABLE to 1,
            VirtualizationCopyKey.HONEYPOT_TIMING_ATTEMPT to 4,
            VirtualizationCopyKey.HONEYPOT_PARITY_ATTEMPT to 7,
            VirtualizationCopyKey.HONEYPOT_ASM_COUNTER_ATTEMPT_UNAVAILABLE to 1,
            VirtualizationCopyKey.HONEYPOT_ASM_COUNTER_ATTEMPT to 5,
            VirtualizationCopyKey.HONEYPOT_ASM_RAW_ATTEMPT to 3,
            VirtualizationCopyKey.HONEYPOT_SYSCALL_ITEM_SUMMARY to 3,
            VirtualizationCopyKey.HONEYPOT_SYSCALL_ATTEMPT_RESULT to 7,
            VirtualizationCopyKey.HONEYPOT_SYSCALL_ATTEMPT_TIMING to 6,
            VirtualizationCopyKey.HONEYPOT_SYSCALL_ATTEMPT_UNSTABLE to 1,
            VirtualizationCopyKey.NAMESPACE_PID_DETAIL_PAIRED to 4,
            VirtualizationCopyKey.NAMESPACE_PID_DETAIL_UNPAIRED to 4,
            VirtualizationCopyKey.NAMESPACE_MOUNT_DETAIL_PAIRED to 3,
            VirtualizationCopyKey.NAMESPACE_MOUNT_DETAIL_UNPAIRED to 3,
        ) + PLURAL_KEYS.associateWith { 1 }
    }
}
