package com.eltavine.duckdetector.features.kernelcheck.ui.copy

import com.eltavine.duckdetector.features.kernelcheck.presentation.copy.KernelCheckCopyKey
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KernelCheckCopyResourceParityTest {

    private val english = parse("values")
    private val chinese = parse("values-zh-rCN")

    @Test
    fun `default and zh rCN define exactly every copy resource and nothing else`() {
        val expectedStrings = KernelCheckCopyKey.entries.filterNot(::isPlural).map(::resourceName).toSet()
        val expectedPlurals = KernelCheckCopyKey.entries.filter(::isPlural).map(::resourceName).toSet()
        assertEquals(161, expectedStrings.size)
        assertEquals(8, expectedPlurals.size)
        assertEquals(169, expectedStrings.size + expectedPlurals.size)
        assertEquals(expectedStrings, english.strings.keys)
        assertEquals(expectedPlurals, english.plurals.keys)
        assertEquals(expectedStrings, chinese.strings.keys)
        assertEquals(expectedPlurals, chinese.plurals.keys)
    }

    @Test
    fun `english uses one and other while zh rCN uses only other for every plural`() {
        assertTrue(english.strings.values.all { it.isNotBlank() })
        assertTrue(chinese.strings.values.all { it.isNotBlank() })
        for (key in KernelCheckCopyKey.entries) {
            if (isPlural(key)) {
                val name = resourceName(key)
                assertEquals("$name English quantities", setOf("one", "other"), english.plurals.getValue(name).keys)
                assertTrue(english.plurals.getValue(name).values.all { it.isNotBlank() })
                assertEquals("$name Chinese quantities", setOf("other"), chinese.plurals.getValue(name).keys)
                assertTrue(chinese.plurals.getValue(name).values.all { it.isNotBlank() })
            }
        }
    }

    @Test
    fun `placeholders are positional, sequentially numbered and typed as the mappers supply them`() {
        for (key in KernelCheckCopyKey.entries) {
            val expected = EXPECTED_PLACEHOLDERS[key] ?: emptyList()
            val name = resourceName(key)
            if (isPlural(key)) {
                english.plurals.getValue(name).forEach { (quantity, text) ->
                    assertPlaceholders("values/$name[$quantity]", text, expected)
                }
                chinese.plurals.getValue(name).forEach { (quantity, text) ->
                    assertPlaceholders("values-zh-rCN/$name[$quantity]", text, expected)
                }
            } else {
                assertPlaceholders("values/$name", english.strings.getValue(name), expected)
                assertPlaceholders("values-zh-rCN/$name", chinese.strings.getValue(name), expected)
            }
        }
    }

    @Test
    fun `other locales carry only complete legacy translations with matching placeholders`() {
        val expectedStrings = english.strings.keys
        val expectedPlurals = setOf(
            "kernelcheck_copy_subtitle_ready",
            "kernelcheck_copy_detail_cve_patched",
        )
        for ((locale, expectedCount) in OTHER_LOCALE_STRINGS) {
            val resources = parse("values-$locale")
            assertEquals("values-$locale strings count", expectedCount, resources.strings.size)
            assertTrue("values-$locale has unknown strings", expectedStrings.containsAll(resources.strings.keys))
            assertEquals("values-$locale plurals", expectedPlurals, resources.plurals.keys)
            resources.strings.forEach { (name, text) ->
                assertTrue("values-$locale/$name must not be blank", text.isNotBlank())
                assertEquals(
                    "values-$locale/$name placeholder tokens differ from English",
                    placeholders(english.strings.getValue(name)),
                    placeholders(text),
                )
            }
            resources.plurals.forEach { (name, items) ->
                assertEquals(
                    "values-$locale/$name quantities",
                    EXPECTED_QUANTITIES.getValue(locale),
                    items.keys,
                )
                items.forEach { (quantity, text) ->
                    assertTrue("values-$locale/$name[$quantity] must not be blank", text.isNotBlank())
                    assertEquals(
                        "values-$locale/$name[$quantity] placeholder tokens differ from English",
                        placeholders(english.plurals.getValue(name).getValue("other")),
                        placeholders(text),
                    )
                }
            }
        }
    }

    @Test
    fun `raw android escapes decode before comparison and apostrophes use backslash escapes`() {
        val locales = listOf("values", "values-zh-rCN") + OTHER_LOCALE_STRINGS.keys.map { "values-$it" }
        for (locale in locales) {
            val rawFile = resourceFile(locale).readText()
            for ((name, rawBody) in rawBodies(locale)) {
                assertFalse("$locale/$name must not rely on &apos;", rawBody.contains("&apos;"))
                val withoutEscapes = ESCAPE.replace(rawBody, "")
                assertFalse(
                    "$locale/$name contains an unescaped apostrophe; Android requires \\'",
                    withoutEscapes.contains("'"),
                )
                val decoded = decodeAndroid(rawBody)
                assertFalse("$locale/$name still contains escaped apostrophes after decoding", decoded.contains("\\'"))
                assertFalse("$locale/$name still contains escaped at-signs after decoding", decoded.contains("\\@"))
                assertFalse("$locale/$name still contains escaped newlines after decoding", decoded.contains("\\n"))
            }
            assertTrue(locale, rawFile.isNotBlank())
        }
        assertEquals("@ mentions", english.strings.getValue("kernelcheck_copy_label_mentions"))
        assertTrue(
            "Apostrophe strings must decode to a literal apostrophe",
            english.strings.getValue("kernelcheck_copy_summary_cpu_mismatch").contains("CPU's"),
        )
        assertEquals(
            listOf("%1\$s", "%2\$s", "%3\$s", "%4\$s", "%5\$s", "%6\$s"),
            placeholders(english.strings.getValue("kernelcheck_copy_detail_identity_mismatch_two")),
        )
        assertTrue(
            "Escaped newlines must decode to real newlines",
            english.strings.getValue("kernelcheck_copy_detail_identity_mismatch_two").contains('\n'),
        )
        assertEquals("@ 提及", chinese.strings.getValue("kernelcheck_copy_label_mentions"))
    }

    private fun assertPlaceholders(name: String, text: String, expected: List<String>) {
        assertTrue("$name must not be blank", text.isNotBlank())
        val found = placeholders(text)
        assertEquals("$name has unexpected placeholders in: $text", expected, found)
        val percentCount = text.count { it == '%' }
        assertEquals("$name must not contain unescaped percent signs: $text", found.size, percentCount)
        val numbered = PLACEHOLDER.findAll(text).map { it.groupValues[1].toInt() }.toList()
        assertEquals("$name placeholders must be sequential", (1..expected.size).toList(), numbered)
    }

    private fun placeholders(text: String): List<String> = PLACEHOLDER.findAll(text).map { it.value }.toList()

    private fun isPlural(key: KernelCheckCopyKey): Boolean = key in PLURAL_KEYS

    private fun resourceName(key: KernelCheckCopyKey): String = when (key) {
        KernelCheckCopyKey.SECTION_IDENTITY -> "kernelcheck_section_identity"
        KernelCheckCopyKey.SECTION_ANOMALIES -> "kernelcheck_section_anomalies"
        KernelCheckCopyKey.SECTION_BEHAVIOR -> "kernelcheck_section_behavior"
        KernelCheckCopyKey.SECTION_IMPACT -> "kernelcheck_section_impact"
        KernelCheckCopyKey.SECTION_METHODS -> "kernelcheck_section_detection_methods"
        KernelCheckCopyKey.SECTION_SCAN -> "kernelcheck_section_scan_summary"
        else -> "kernelcheck_copy_${key.name.lowercase()}"
    }

    private fun resourceFile(locale: String): File {
        val relative = "feature/kernelcheck/ui/src/main/res/$locale/strings.xml"
        var directory: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (directory != null && visited.add(directory)) {
            val candidate = File(directory, relative)
            if (candidate.isFile) return candidate
            directory = directory.parentFile
        }
        error("Cannot locate $relative from ${System.getProperty("user.dir")}")
    }

    private fun rawBodies(locale: String): List<Pair<String, String>> {
        val xml = resourceFile(locale).readText()
        val result = mutableListOf<Pair<String, String>>()
        for (string in STRING.findAll(xml)) {
            result += string.groupValues[1] to string.groupValues[2]
        }
        for (plural in PLURAL.findAll(xml)) {
            for (item in ITEM.findAll(plural.groupValues[2])) {
                result += "${plural.groupValues[1]}[${item.groupValues[1]}]" to item.groupValues[2]
            }
        }
        return result
    }

    private fun parse(locale: String): ParsedResources {
        val xml = resourceFile(locale).readText()
        val strings = STRING.findAll(xml).associate { it.groupValues[1] to decodeAndroid(it.groupValues[2]) }
        val plurals = PLURAL.findAll(xml).associate { plural ->
            plural.groupValues[1] to ITEM.findAll(plural.groupValues[2]).associate { item ->
                item.groupValues[1] to decodeAndroid(item.groupValues[2])
            }
        }
        return ParsedResources(strings, plurals)
    }

    /** Decodes XML entities and Android resource backslash escapes, including \' and \@. */
    private fun decodeAndroid(raw: String): String {
        val out = StringBuilder()
        var index = 0
        while (index < raw.length) {
            val char = raw[index]
            when {
                char == '\\' && index + 1 < raw.length -> {
                    val next = raw[index + 1]
                    index += 2
                    when (next) {
                        'n' -> out.append('\n')
                        't' -> out.append('\t')
                        'r' -> out.append('\r')
                        'u' -> {
                            require(index + 4 <= raw.length) { "Truncated unicode escape in $raw" }
                            out.append(raw.substring(index, index + 4).toInt(16).toChar())
                            index += 4
                        }
                        else -> out.append(next)
                    }
                }
                char == '&' -> {
                    val end = raw.indexOf(';', index)
                    val decoded = if (end > index) decodeEntity(raw.substring(index + 1, end)) else null
                    if (decoded != null) {
                        out.append(decoded)
                        index = end + 1
                    } else {
                        out.append(char)
                        index++
                    }
                }
                else -> {
                    out.append(char)
                    index++
                }
            }
        }
        return out.toString()
    }

    private fun decodeEntity(entity: String): String? = when {
        entity == "amp" -> "&"
        entity == "lt" -> "<"
        entity == "gt" -> ">"
        entity == "quot" -> "\""
        entity == "apos" -> "'"
        entity.startsWith("#x") || entity.startsWith("#X") -> entity.drop(2).toIntOrNull(16)?.toChar()?.toString()
        entity.startsWith("#") -> entity.drop(1).toIntOrNull()?.toChar()?.toString()
        else -> null
    }

    private data class ParsedResources(
        val strings: Map<String, String>,
        val plurals: Map<String, Map<String, String>>,
    )

    private companion object {
        val STRING = Regex("""<string\s+name="([^"]+)"[^>]*>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
        val PLURAL = Regex("""<plurals\s+name="([^"]+)"[^>]*>(.*?)</plurals>""", RegexOption.DOT_MATCHES_ALL)
        val ITEM = Regex("""<item\s+quantity="([^"]+)"[^>]*>(.*?)</item>""", RegexOption.DOT_MATCHES_ALL)
        val PLACEHOLDER = Regex("""%(\d+)[$][a-z]""")
        val ESCAPE = Regex("""\\u[0-9a-fA-F]{4}|\\.""")

        val PLURAL_KEYS = setOf(
            KernelCheckCopyKey.SUBTITLE_READY,
            KernelCheckCopyKey.VERDICT_HARD,
            KernelCheckCopyKey.IDENTITY_CONSISTENT,
            KernelCheckCopyKey.READS_AGREE,
            KernelCheckCopyKey.CPU_AGREE,
            KernelCheckCopyKey.ARM64_MISMATCH_VALUE,
            KernelCheckCopyKey.CMDLINE_HITS_VALUE,
            KernelCheckCopyKey.DETAIL_CVE_PATCHED,
        )

        val OTHER_LOCALE_STRINGS = mapOf(
            "ar" to 84,
            "ja" to 85,
            "ko" to 85,
            "pt-rBR" to 84,
            "th" to 85,
            "uk" to 85,
            "vi" to 85,
            "zh-rTW" to 85,
        )

        val EXPECTED_QUANTITIES = mapOf(
            "ar" to setOf("zero", "one", "two", "few", "many", "other"),
            "ja" to setOf("other"),
            "ko" to setOf("other"),
            "pt-rBR" to setOf("one", "many", "other"),
            "th" to setOf("other"),
            "uk" to setOf("one", "few", "many", "other"),
            "vi" to setOf("other"),
            "zh-rTW" to setOf("other"),
        )

        val EXPECTED_PLACEHOLDERS = mapOf(
            KernelCheckCopyKey.IDENTITY_NO_DATA to listOf("%1\$s"),
            KernelCheckCopyKey.IDENTITY_SOURCE_LABEL to listOf("%1\$s"),
            KernelCheckCopyKey.IDENTITY_MISMATCH_VALUE_ONE to listOf("%1\$s"),
            KernelCheckCopyKey.IDENTITY_MISMATCH_VALUE_TWO to listOf("%1\$s", "%2\$s"),
            KernelCheckCopyKey.DETAIL_NON_LATIN_NO_SCRIPTS to listOf("%1\$s"),
            KernelCheckCopyKey.DETAIL_NON_LATIN_WITH_SCRIPTS to listOf("%1\$s", "%2\$s"),
            KernelCheckCopyKey.DETAIL_NON_RELEASE_VERSION to listOf("%1\$s"),
            KernelCheckCopyKey.DETAIL_IDENTITY_MISMATCH_ONE to listOf("%1\$s", "%2\$s", "%3\$s"),
            KernelCheckCopyKey.DETAIL_IDENTITY_MISMATCH_TWO to listOf(
                "%1\$s", "%2\$s", "%3\$s", "%4\$s", "%5\$s", "%6\$s",
            ),
            KernelCheckCopyKey.DETAIL_CVE_UNPATCHED to listOf("%1\$s", "%2\$s"),
            KernelCheckCopyKey.DETAIL_CVE_PARTIAL to listOf("%1\$s", "%2\$s"),
            KernelCheckCopyKey.PROBE_BYPASSED to listOf("%1\$s"),
            KernelCheckCopyKey.PROBE_BLOCKED to listOf("%1\$s"),
            KernelCheckCopyKey.PROBE_NOT_EXECUTED to listOf("%1\$s"),
            KernelCheckCopyKey.CPU_PARTIAL to listOf("%1\$s", "%2\$s"),
            KernelCheckCopyKey.CPU_RAW_TAIL to listOf("%1\$s", "%2\$s"),
            KernelCheckCopyKey.CPU_OBSERVATION_AFFINITY_FAILED to listOf("%1\$s", "%2\$s", "%3\$s", "%4\$s"),
            KernelCheckCopyKey.CPU_OBSERVATION_CACHED_MIDR_UNAVAILABLE to listOf(
                "%1\$s", "%2\$s", "%3\$s", "%4\$s",
            ),
            KernelCheckCopyKey.CPU_OBSERVATION_MRS_NOT_CONFIRMED to listOf(
                "%1\$s", "%2\$s", "%3\$s", "%4\$s", "%5\$s",
            ),
            KernelCheckCopyKey.CPU_OBSERVATION_MRS_UNSTABLE to listOf(
                "%1\$s", "%2\$s", "%3\$s", "%4\$s",
            ),
            KernelCheckCopyKey.CPU_OBSERVATION_MRS_UNAVAILABLE to listOf(
                "%1\$s", "%2\$s", "%3\$s", "%4\$s",
            ),
            KernelCheckCopyKey.CPU_OBSERVATION_CONSISTENT to listOf("%1\$s", "%2\$s", "%3\$s", "%4\$s"),
            KernelCheckCopyKey.CPU_OBSERVATION_MISMATCH to listOf("%1\$s", "%2\$s", "%3\$s", "%4\$s"),
            KernelCheckCopyKey.SUBTITLE_READY to listOf("%1\$s", "%2\$s", "%3\$s"),
            KernelCheckCopyKey.VERDICT_HARD to listOf("%1\$s"),
            KernelCheckCopyKey.IDENTITY_CONSISTENT to listOf("%1\$s"),
            KernelCheckCopyKey.READS_AGREE to listOf("%1\$s"),
            KernelCheckCopyKey.CPU_AGREE to listOf("%1\$s"),
            KernelCheckCopyKey.ARM64_MISMATCH_VALUE to listOf("%1\$s"),
            KernelCheckCopyKey.CMDLINE_HITS_VALUE to listOf("%1\$s"),
            KernelCheckCopyKey.DETAIL_CVE_PATCHED to listOf("%1\$s"),
        )
    }
}
