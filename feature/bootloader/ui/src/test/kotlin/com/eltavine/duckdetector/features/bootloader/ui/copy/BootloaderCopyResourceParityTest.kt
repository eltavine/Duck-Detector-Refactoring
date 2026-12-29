package com.eltavine.duckdetector.features.bootloader.ui.copy

import com.eltavine.duckdetector.features.bootloader.presentation.copy.BootloaderCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class BootloaderCopyResourceParityTest {

    private val defaultResources = parse(resourceFile("values"))
    private val zhResources = parse(resourceFile("values-zh-rCN"))

    @Test
    fun defaultEnglishResourcesContainEveryKeyAndZhRcnMirrorsThem() {
        val expectedStrings = BootloaderCopyKey.entries.filterNot { it.isPlural() }.map { it.resourceName() }.toSet()
        val expectedPlurals = BootloaderCopyKey.entries.filter { it.isPlural() }.map { it.resourceName() }.toSet()
        val defaultCopyKeys = defaultResources.strings.keys.filter { it.startsWith("bootloader_copy_") }.toSet()
        val zhCopyKeys = zhResources.strings.keys.filter { it.startsWith("bootloader_copy_") }.toSet()
        assertEquals(expectedStrings, defaultCopyKeys)
        assertEquals(expectedPlurals, defaultResources.plurals.keys)
        assertEquals(defaultCopyKeys, zhCopyKeys)
        assertEquals(defaultResources.plurals.keys, zhResources.plurals.keys)
        assertTrue(defaultResources.strings.values.all { it.isNotBlank() })
        assertTrue(zhResources.strings.values.all { it.isNotBlank() })
    }

    @Test
    fun everyStringHasMatchingSequentialPlaceholdersAcrossLocales() {
        defaultResources.strings.forEach { (name, english) ->
            val chinese = zhResources.strings.getValue(name)
            val englishPlaceholders = placeholders(english)
            assertEquals(
                "$name placeholders must match between English and zh-rCN",
                englishPlaceholders.sortedBy { it.first.toInt() },
                placeholders(chinese).sortedBy { it.first.toInt() },
            )
            assertSequentialPlaceholders("en:$name", english, englishPlaceholders)
            assertSequentialPlaceholders("zh-rCN:$name", chinese, placeholders(chinese))
        }
    }

    @Test
    fun pluralsDefineTheExpectedQuantitiesAndMatchingPlaceholders() {
        BootloaderCopyKey.entries.filter { it.isPlural() }.forEach { key ->
            val name = key.resourceName()
            val english = defaultResources.plurals.getValue(name)
            val chinese = zhResources.plurals.getValue(name)
            assertEquals(setOf("one", "other"), english.items.keys)
        assertEquals(setOf("one", "other"), chinese.items.keys)
            val one = english.items.getValue("one")
            val other = english.items.getValue("other")
            val zhOne = chinese.items.getValue("one")
            val zhOther = chinese.items.getValue("other")
            assertEquals(placeholders(one).sortedBy { it.first.toInt() }, placeholders(other).sortedBy { it.first.toInt() })
            assertEquals(placeholders(other).sortedBy { it.first.toInt() }, placeholders(zhOther).sortedBy { it.first.toInt() })
            assertEquals(placeholders(one).sortedBy { it.first.toInt() }, placeholders(zhOne).sortedBy { it.first.toInt() })
            listOf("one" to one, "other" to other, "zh-one" to zhOne, "zh-other" to zhOther).forEach { (quantity, text) ->
                val found = placeholders(text)
                assertEquals(1, found.size)
                assertSequentialPlaceholders("$name[$quantity]", text, found)
            }
        }
    }

    private fun assertSequentialPlaceholders(name: String, text: String, found: List<Pair<String, String>>) {
        val indices = found.map { it.first.toInt() }.sorted()
        assertEquals("$name placeholders must be sequential: $text", (1..indices.size).toList(), indices)
        assertEquals("$name must not contain stray percent signs: $text", found.size, text.count { it == '%' })
        assertTrue("$name must use string placeholders with a type: $text", found.all { (_, type) -> type == "s" })
    }

    private fun placeholders(text: String): List<Pair<String, String>> =
        PLACEHOLDER.findAll(text).map { it.groupValues[1] to it.groupValues[2] }.toList()

    private fun BootloaderCopyKey.isPlural(): Boolean = name in PLURAL_KEYS

    private fun BootloaderCopyKey.resourceName(): String = "bootloader_copy_${name.lowercase()}"

    private fun resourceFile(valuesDir: String): File {
        val relative = "feature/bootloader/ui/src/main/res/$valuesDir/strings.xml"
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val rooted = File(candidate, relative)
            if (rooted.isFile) return rooted
            if (candidate.name == "ui" && candidate.parentFile?.name == "bootloader") {
                val moduleLocal = File(candidate, "src/main/res/$valuesDir/strings.xml")
                if (moduleLocal.isFile) return moduleLocal
            }
            candidate = candidate.parentFile
        }
        error("Cannot locate $relative from user.dir=${System.getProperty("user.dir")}")
    }

    private data class PluralResource(val items: Map<String, String>)

    private data class ParsedResources(
        val strings: Map<String, String>,
        val plurals: Map<String, PluralResource>,
    )

    private fun parse(file: File): ParsedResources {
        val xml = file.readText()
        val pluralBlocks = PLURAL.findAll(xml).associate { match ->
            val items = ITEM.findAll(match.groupValues[2]).associate { it.groupValues[1] to it.groupValues[2] }
            match.groupValues[1] to PluralResource(items)
        }
        val stringEntries = STRING.findAll(xml).associate { it.groupValues[1] to it.groupValues[2] }
        return ParsedResources(stringEntries, pluralBlocks)
    }

    private companion object {
        val STRING = Regex("""<string\s+name="([^"]+)"[^>]*>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
        val PLURAL = Regex("""<plurals\s+name="([^"]+)"[^>]*>(.*?)</plurals>""", RegexOption.DOT_MATCHES_ALL)
        val ITEM = Regex("""<item\s+quantity="([^"]+)"[^>]*>(.*?)</item>""", RegexOption.DOT_MATCHES_ALL)
        val PLACEHOLDER = Regex("""%(\d+)[$]([sd])""")
        val PLURAL_KEYS = setOf("VERDICT_CRITICAL", "VERDICT_DRM_REVIEW", "VERDICT_BOOT_REVIEW")
    }
}
