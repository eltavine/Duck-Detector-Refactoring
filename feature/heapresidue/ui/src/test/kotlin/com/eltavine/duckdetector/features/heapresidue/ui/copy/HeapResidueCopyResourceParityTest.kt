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

package com.eltavine.duckdetector.features.heapresidue.ui.copy

import com.eltavine.duckdetector.features.heapresidue.presentation.copy.HeapResidueCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class HeapResidueCopyResourceParityTest {

    private val defaultResources = parse(resourceFile("values"))
    private val zhResources = parse(resourceFile("values-zh-rCN"))

    @Test
    fun `default english resources contain every heapresidue string and plural with no stale keys`() {
        val expectedStrings = HeapResidueCopyKey.entries
            .filter { !it.isPlural() }
            .map { it.resourceName() }
            .toSet()
        val expectedPlurals = HeapResidueCopyKey.entries
            .filter { it.isPlural() }
            .map { it.resourceName() }
            .toSet()
        assertEquals(72, expectedStrings.size)
        assertEquals(6, expectedPlurals.size)
        assertEquals(expectedStrings, defaultResources.strings.keys)
        assertEquals(expectedPlurals, defaultResources.plurals.keys)
    }

    @Test
    fun `zh rCN defines exactly the same heapresidue copy keys as default english`() {
        assertEquals(defaultResources.strings.keys, zhResources.strings.keys)
        assertEquals(defaultResources.plurals.keys, zhResources.plurals.keys)
        assertEquals(72, zhResources.strings.size)
        assertEquals(6, zhResources.plurals.size)
    }

    @Test
    fun `typed capture timeout keeps canonical english and resolves chinese copy`() {
        val resource = HeapResidueCopyKey.FAILURE_CAPTURE_TIMEOUT.resourceName()
        assertEquals("Heap capture timed out", defaultResources.strings.getValue(resource))
        assertEquals("堆捕获超时", zhResources.strings.getValue(resource))
    }

    @Test
    fun `other locales carry only complete legacy translations and no partial new copy`() {
        val expectedLegacyKeys = LEGACY_REUSED_KEYS.map { "heapresidue_copy_$it" }.toSet()
        assertEquals(33, expectedLegacyKeys.size)
        LEGACY_LOCALES.forEach { locale ->
            val resources = parse(resourceFile("values-$locale"))
            assertEquals("values-$locale strings", expectedLegacyKeys, resources.strings.keys)
            assertTrue("values-$locale must not contain partial plurals", resources.plurals.isEmpty())
            resources.strings.forEach { (name, text) ->
                assertTrue("values-$locale:$name must not be blank", text.isNotBlank())
            }
        }
    }

    @Test
    fun `every string has the exact sequential placeholders its mapper supplies`() {
        listOf("default" to defaultResources, "zh-rCN" to zhResources).forEach { (locale, resources) ->
            resources.strings.forEach { (name, text) ->
                val expectedArgs = if (name == HeapResidueCopyKey.DETAIL_SIGNAL_ARGUMENT_TRACE.resourceName()) 1 else 0
                assertPlaceholders("$locale:$name", text, expectedArgs)
            }
        }
        assertEquals(
            setOf(HeapResidueCopyKey.DETAIL_SIGNAL_ARGUMENT_TRACE.resourceName()),
            defaultResources.strings.keys.filter { name ->
                PLACEHOLDER.containsMatchIn(defaultResources.strings.getValue(name))
            }.toSet(),
        )
        assertEquals(
            setOf(HeapResidueCopyKey.DETAIL_SIGNAL_ARGUMENT_TRACE.resourceName()),
            zhResources.strings.keys.filter { name ->
                PLACEHOLDER.containsMatchIn(zhResources.strings.getValue(name))
            }.toSet(),
        )
    }

    @Test
    fun `all Count plurals define valid quantities with one sequential placeholder`() {
        val pluralKeys = HeapResidueCopyKey.entries.filter { it.isPlural() }
        assertEquals(6, pluralKeys.size)
        pluralKeys.forEach { key ->
            val name = key.resourceName()
            val english = defaultResources.plurals.getValue(name)
            assertEquals("$name quantities", setOf("one", "other"), english.items.keys)
            english.items.forEach { (quantity, text) ->
                assertPlaceholders("$name[$quantity]", text, 1)
            }
            val chinese = zhResources.plurals.getValue(name)
            assertEquals("zh:$name quantities", setOf("other"), chinese.items.keys)
            chinese.items.forEach { (quantity, text) ->
                assertPlaceholders("zh:$name[$quantity]", text, 1)
            }
        }
    }

    @Test
    fun `mapper plural keys are exactly the plural resources`() {
        val pluralKeys = HeapResidueCopyKey.entries.filter { it.isPlural() }.toSet()
        assertEquals(
            setOf(
                HeapResidueCopyKey.PLURAL_TRACES_COUNT,
                HeapResidueCopyKey.PLURAL_ARGUMENTS_COUNT,
                HeapResidueCopyKey.PLURAL_BYTES_COUNT,
                HeapResidueCopyKey.PLURAL_MILLIS_COUNT,
                HeapResidueCopyKey.PLURAL_GC_RUNS_COUNT,
                HeapResidueCopyKey.PLURAL_TARGET_TRACES_COUNT,
            ),
            pluralKeys,
        )
        assertEquals(HeapResidueCopyKey.entries.size, 72 + 6)
    }

    private fun assertPlaceholders(name: String, text: String, expectedArgs: Int) {
        assertTrue("$name must not be blank", text.isNotBlank())
        val found = PLACEHOLDER.findAll(text).map { it.groupValues[1].toInt() }.toList()
        val percentCount = text.count { it == '%' }
        assertEquals("$name has unexpected placeholders in: $text", (1..expectedArgs).toList(), found.sorted())
        assertEquals("$name must not contain unescaped percent signs: $text", found.size, percentCount)
    }

    private fun HeapResidueCopyKey.isPlural(): Boolean = name.startsWith("PLURAL_")

    private fun HeapResidueCopyKey.resourceName(): String = "heapresidue_copy_${name.lowercase()}"

    private fun resourceFile(valuesDir: String): File {
        val relative = "feature/heapresidue/ui/src/main/res/$valuesDir/strings.xml"
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val rooted = File(candidate, relative)
            if (rooted.isFile) return rooted
            if (candidate.name == "ui" && candidate.parentFile?.name == "heapresidue") {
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

        val LEGACY_LOCALES = listOf("ar", "ja", "ko", "pt-rBR", "th", "uk", "vi", "zh-rTW")

        val LEGACY_REUSED_KEYS = listOf(
            "title",
            "subtitle",
            "verdict_scanning",
            "verdict_probe_unavailable",
            "verdict_not_evaluated",
            "verdict_unsupported",
            "verdict_inconclusive",
            "verdict_no_target_trace",
            "verdict_target_traces_observed",
            "summary_loading",
            "summary_failed",
            "summary_not_evaluated",
            "summary_unsupported",
            "summary_unavailable",
            "summary_inconclusive",
            "summary_not_observed",
            "value_pending",
            "value_unavailable",
            "value_unsupported",
            "value_inconclusive",
            "value_not_evaluated",
            "value_unknown",
            "value_saved_locally",
            "value_size_limit_exceeded",
            "value_retention_failed",
            "label_traces",
            "label_arguments",
            "label_snapshot",
            "label_coverage",
            "section_signals",
            "section_impact",
            "section_methods",
            "section_scan",
        )
    }
}
