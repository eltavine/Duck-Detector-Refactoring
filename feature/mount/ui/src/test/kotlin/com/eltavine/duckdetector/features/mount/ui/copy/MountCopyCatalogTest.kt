package com.eltavine.duckdetector.features.mount.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.mount.presentation.copy.MountCopyKey
import com.eltavine.duckdetector.features.mount.ui.R
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

class MountCopyCatalogTest {
    @Test fun catalogBindsEveryKeyToItsOwnFeatureResource() {
        assertEquals(MountCopyKey.entries.toSet(), MountCopyCatalog.keys)
        assertEquals(MountCopyKey.entries.size, MountCopyCatalog.size)
        val ids = mutableSetOf<Int>()
        for (key in MountCopyKey.entries) {
            val entry = MountCopyCatalog[key]!!
            val plural = key in PLURALS
            val name = resourceName(key)
            when (entry) {
                is CopyEntry.Text -> {
                    assertFalse("$key must be a plural", plural)
                    assertTrue("$key resource", entry.resourceId != 0)
                    assertTrue("duplicate resource for $key", ids.add(entry.resourceId))
                }
                is CopyEntry.Plural -> {
                    assertTrue("$key must be a plural", plural)
                    assertTrue("$key resource", entry.resourceId != 0)
                    assertTrue("duplicate resource for $key", ids.add(entry.resourceId))
                }
            }
        }
        assertEquals(384, ids.size)
    }

    @Test fun defaultAndChineseDefineAllKeysWithMatchingPlaceholdersAndPluralShapes() {
        val en = resource("values")
        val zh = resource("values-zh-rCN")
        val textNames = MountCopyKey.entries.filter { it !in PLURALS }.map(::resourceName).toSet()
        val pluralNames = MountCopyKey.entries.filter { it in PLURALS }.map(::resourceName).toSet()
        assertEquals(textNames, en.strings.keys)
        assertEquals(textNames, zh.strings.keys)
        assertEquals(pluralNames, en.plurals.keys)
        assertEquals(pluralNames, zh.plurals.keys)
        assertEquals(369, textNames.size)
        assertEquals(15, pluralNames.size)
        for (name in textNames) {
            assertTrue("$name blank", en.strings.getValue(name).isNotBlank())
            assertTrue("zh $name blank", zh.strings.getValue(name).isNotBlank())
            assertEquals("placeholders for $name", formatTokens(en.strings.getValue(name)), formatTokens(zh.strings.getValue(name)))
        }
        for (name in pluralNames) {
            val enForms = en.plurals.getValue(name)
            val zhForms = zh.plurals.getValue(name)
            assertTrue("en $name other", "other" in enForms)
            assertTrue("zh $name other", "other" in zhForms)
            assertTrue("zh $name categories", zhForms.keys.all { it in enForms.keys })
            assertEquals("plural placeholders for $name", formatTokens(enForms.getValue("other")), formatTokens(zhForms.getValue("other")))
            for ((quantity, value) in zhForms) {
                assertTrue("zh $name/$quantity blank", value.isNotBlank())
                assertEquals("zh plural arity for $name/$quantity", formatTokens(enForms.getValue("other")), formatTokens(value))
            }
            for ((quantity, value) in enForms) {
                assertTrue("en $name/$quantity blank", value.isNotBlank())
                assertEquals("en plural arity for $name/$quantity", formatTokens(enForms.getValue("other")), formatTokens(value))
            }
        }
    }

    private data class Resources(val strings: Map<String, String>, val plurals: Map<String, Map<String, String>>)

    private fun resourceName(key: MountCopyKey): String {
        return if (key.name.startsWith("SECTION_")) {
            "mount_section_" + key.name.removePrefix("SECTION_").lowercase()
        } else {
            "mount_card_" + key.name.lowercase()
        }
    }

    private fun formatTokens(value: String): List<String> {
        val found = FORMAT.findAll(value).map { it.value }.toList()
        val remainder = FORMAT.replace(value, "").replace("%%", "")
        assertFalse("unpositioned or unsupported format in $value", remainder.contains('%'))
        return found
    }

    private fun resource(locale: String): Resources {
        val copy = locate(locale, "mount_card_copy.xml").let(::parse)
        val parts = locate(locale, "mount_part_copy.xml").let(::parse)
        val legacy = locate(locale, "strings.xml").let(::parse)
        val sections = legacy.strings.filterKeys { it.startsWith("mount_section_") }
        assertTrue("duplicate copy keys across feature files", copy.strings.keys.intersect(parts.strings.keys).isEmpty())
        assertTrue("parts file must not define plurals", parts.plurals.isEmpty())
        return Resources(copy.strings + parts.strings + sections, copy.plurals)
    }

    private fun locate(locale: String, file: String): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (dir != null) {
            for (rel in listOf("src/main/res/$locale/$file", "ui/src/main/res/$locale/$file", "feature/mount/ui/src/main/res/$locale/$file")) {
                val candidate = File(dir, rel)
                if (candidate.isFile) return candidate
            }
            dir = dir.parentFile
        }
        error("Cannot locate mount $locale/$file")
    }

    private fun parse(file: File): Resources {
        val root = DocumentBuilderFactory.newInstance().apply {
            setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        }.newDocumentBuilder().parse(file).documentElement
        val strings = linkedMapOf<String, String>()
        val plurals = linkedMapOf<String, Map<String, String>>()
        for (name in root.childElements("string")) {
            val key = name.getAttribute("name")
            assertTrue("duplicate $key", !strings.containsKey(key))
            strings[key] = name.textContent
        }
        for (name in root.childElements("plurals")) {
            val key = name.getAttribute("name")
            assertTrue("duplicate $key", !plurals.containsKey(key))
            val forms = linkedMapOf<String, String>()
            for (q in name.childElements("item")) {
                val quantity = q.getAttribute("quantity")
                assertTrue("duplicate $key/$quantity", !forms.containsKey(quantity))
                forms[quantity] = q.textContent
            }
            plurals[key] = forms
        }
        return Resources(strings, plurals)
    }

    private fun Element.childElements(tag: String): List<Element> {
        val nodes = getElementsByTagName(tag)
        return (0 until nodes.length).map { nodes.item(it) as Element }
    }

    private companion object {
        val FORMAT = Regex("""%(\d+)\$[a-z]""")
        val PLURALS = setOf(
            MountCopyKey.SUBTITLE_READY, MountCopyKey.VERDICT_CRITICAL_MOUNT, MountCopyKey.VERDICT_CRITICAL_STARTUP,
            MountCopyKey.VERDICT_REVIEW_MOUNT, MountCopyKey.VERDICT_REVIEW_STARTUP, MountCopyKey.VALUE_PERCENT,
            MountCopyKey.COUNT, MountCopyKey.COUNT_VIEWS, MountCopyKey.COUNT_HITS, MountCopyKey.COUNT_SIGNALS,
            MountCopyKey.COUNT_REVIEW_ITEMS, MountCopyKey.COUNT_ROOT_MOUNTS, MountCopyKey.COUNT_MOUNTS,
            MountCopyKey.COUNT_MOUNTINFO, MountCopyKey.COUNT_MAP_LINES,
        )
    }
}
