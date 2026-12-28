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

package com.eltavine.duckdetector.features.su.ui.copy

import com.eltavine.duckdetector.features.su.presentation.copy.SuCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SuCopyResourceParityTest {

    private val defaultResources = parse(resourceFile("values"))
    private val zhResources = parse(resourceFile("values-zh-rCN"))

    @Test
    fun `default english resources contain every su copy string and no stale su copy strings`() {
        val expected = SuCopyKey.entries
            .filter { it != SuCopyKey.METHOD_DETAIL_UNOBSERVED_PATHS }
            .map { "su_copy_${it.name.lowercase()}" }
            .toSet()

        assertEquals(expected, defaultResources.strings.keys.filter { it.startsWith("su_copy_") }.toSet())
        assertEquals(81, expected.size)
    }

    @Test
    fun `fixed scan failure fallback has explicit English and zh rCN copy`() {
        val name = "su_copy_error_scan_failed"

        assertEquals("SU scan failed.", defaultResources.strings.getValue(name))
        assertEquals("SU 扫描失败。", zhResources.strings.getValue(name))
    }

    @Test
    fun `zh rCN defines exactly the same su copy keys as default english`() {
        assertEquals(defaultResources.strings.keys, zhResources.strings.keys)
        assertEquals(defaultResources.plurals.keys, zhResources.plurals.keys)
    }

    @Test
    fun `su resources keep the five card section headings in both locales`() {
        val sections = setOf(
            "su_section_root_artifacts",
            "su_section_native_context",
            "su_section_impact",
            "su_section_detection_methods",
            "su_section_scan_summary",
        )

        assertTrue(sections.all { it in defaultResources.strings.keys })
        assertTrue(sections.all { it in zhResources.strings.keys })
        sections.forEach { name ->
            assertPlaceholders(name, defaultResources.strings.getValue(name), 0)
            assertPlaceholders("zh:$name", zhResources.strings.getValue(name), 0)
        }
    }

    @Test
    fun `default and zh rCN unobserved paths plural define one and other with both placeholders`() {
        val name = "su_copy_method_detail_unobserved_paths"
        listOf(defaultResources, zhResources).forEach { resources ->
            assertEquals(setOf("su_copy_method_detail_unobserved_paths"), resources.plurals.keys)
            val plural = resources.plurals.getValue(name)
            assertEquals(setOf("one", "other"), plural.items.keys)
            plural.items.forEach { (quantity, text) ->
                assertPlaceholders("$name[$quantity]", text, 2)
            }
        }
    }

    @Test
    fun `every su copy string and translation has sequential placeholders and no stray percent signs`() {
        SuCopyKey.entries.forEach { key ->
            val name = "su_copy_${key.name.lowercase()}"
            val expectedArgs = EXPECTED_ARGS.getValue(key)
            if (key == SuCopyKey.METHOD_DETAIL_UNOBSERVED_PATHS) {
                defaultResources.plurals.getValue(name).items.forEach { (q, text) ->
                    assertPlaceholders("$name[$q]", text, expectedArgs)
                }
                zhResources.plurals.getValue(name).items.forEach { (q, text) ->
                    assertPlaceholders("zh:$name[$q]", text, expectedArgs)
                }
            } else {
                assertPlaceholders(name, defaultResources.strings.getValue(name), expectedArgs)
                assertPlaceholders("zh:$name", zhResources.strings.getValue(name), expectedArgs)
            }
        }
    }

    @Test
    fun `placeholder counts match mapper arguments for every keyed message`() {
        assertEquals(SuCopyKey.entries.size, EXPECTED_ARGS.keys.size)
        assertEquals(81, defaultResources.strings.keys.count { it.startsWith("su_copy_") })
        assertEquals(1, defaultResources.plurals.size)
    }

    private fun assertPlaceholders(name: String, text: String, expectedArgs: Int) {
        assertTrue("$name must not be blank", text.isNotBlank())
        val found = PLACEHOLDER.findAll(text).map { it.groupValues[1].toInt() }.toList()
        val percentCount = text.count { it == '%' }
        assertEquals("$name has unexpected placeholders in: $text", (1..expectedArgs).toList(), found.sorted())
        assertEquals("$name must not contain unescaped percent signs: $text", found.size, percentCount)
    }

    private fun resourceFile(valuesDir: String): File {
        val relative = "feature/su/ui/src/main/res/$valuesDir/strings.xml"
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val rooted = File(candidate, relative)
            if (rooted.isFile) return rooted
            if (candidate.name == "ui" && candidate.parentFile?.name == "su") {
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
        val PLACEHOLDER = Regex("""%(\d+)[$]s""")

        val EXPECTED_ARGS: Map<SuCopyKey, Int> = mapOf(
            SuCopyKey.SUBTITLE_READY_NATIVE to 2,
            SuCopyKey.SUBTITLE_READY_FALLBACK to 2,
            SuCopyKey.VERDICT_DAEMON_DETECTED to 1,
            SuCopyKey.SUMMARY_DAEMON_FOOTPRINTS to 1,
            SuCopyKey.DAEMON_NAMES_OVERFLOW to 2,
            SuCopyKey.DETAIL_PROBE_NATIVE to 2,
            SuCopyKey.METHOD_DETAIL_UNOBSERVED_PATHS to 2,
            SuCopyKey.METHOD_DETAIL_SELF_CHECKS_AND_PROCESSES to 4,
            SuCopyKey.METHOD_DETAIL_SELF_AND_CHECKS to 3,
            SuCopyKey.METHOD_DETAIL_SELF_WITH_PROCESSES to 2,
            SuCopyKey.METHOD_DETAIL_SELF to 1,
            SuCopyKey.METHOD_DETAIL_CHECKS_WITH_PROCESSES to 3,
            SuCopyKey.METHOD_DETAIL_CHECKS to 2,
        ) + SuCopyKey.entries.filter { key ->
            key !in setOf(
                SuCopyKey.SUBTITLE_READY_NATIVE,
                SuCopyKey.SUBTITLE_READY_FALLBACK,
                SuCopyKey.VERDICT_DAEMON_DETECTED,
                SuCopyKey.SUMMARY_DAEMON_FOOTPRINTS,
                SuCopyKey.DAEMON_NAMES_OVERFLOW,
                SuCopyKey.DETAIL_PROBE_NATIVE,
                SuCopyKey.METHOD_DETAIL_UNOBSERVED_PATHS,
                SuCopyKey.METHOD_DETAIL_SELF_CHECKS_AND_PROCESSES,
                SuCopyKey.METHOD_DETAIL_SELF_AND_CHECKS,
                SuCopyKey.METHOD_DETAIL_SELF_WITH_PROCESSES,
                SuCopyKey.METHOD_DETAIL_SELF,
                SuCopyKey.METHOD_DETAIL_CHECKS_WITH_PROCESSES,
                SuCopyKey.METHOD_DETAIL_CHECKS,
            )
        }.associateWith { 0 }
    }
}
