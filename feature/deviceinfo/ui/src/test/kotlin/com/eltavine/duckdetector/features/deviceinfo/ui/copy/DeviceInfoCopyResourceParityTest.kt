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

package com.eltavine.duckdetector.features.deviceinfo.ui.copy

import com.eltavine.duckdetector.features.deviceinfo.presentation.copy.DeviceInfoCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class DeviceInfoCopyResourceParityTest {

    private val defaultResources = parse(resourceFile("values"))
    private val zhResources = parse(resourceFile("values-zh-rCN"))

    @Test
    fun `default english resources contain every Device Info string and plural with canonical English`() {
        assertEquals(CANONICAL_ENGLISH_STRINGS, defaultResources.strings)
        assertEquals(setOf("deviceinfo_copy_subtitle_ready"), defaultResources.plurals.keys)
        assertEquals(
            mapOf(
                "one" to "%1\$s local device fact",
                "other" to "%1\$s local device facts",
            ),
            defaultResources.plurals.getValue("deviceinfo_copy_subtitle_ready").items,
        )
    }

    @Test
    fun `zh rCN defines exactly the same keys quantities and translated text as default`() {
        assertEquals(defaultResources.strings.keys, zhResources.strings.keys)
        assertEquals(defaultResources.plurals.keys, zhResources.plurals.keys)

        val pluralName = "deviceinfo_copy_subtitle_ready"
        val defaultPlural = defaultResources.plurals.getValue(pluralName)
        val zhPlural = zhResources.plurals.getValue(pluralName)
        assertEquals(defaultPlural.items.keys, zhPlural.items.keys)
        assertEquals(setOf("one", "other"), zhPlural.items.keys)
        zhPlural.items.forEach { (quantity, text) ->
            assertTrue("zh plural $quantity is blank", text.isNotBlank())
            assertTrue("zh plural $quantity must be translated: $text", text != defaultPlural.items.getValue(quantity))
        }
        zhResources.strings.forEach { (name, text) ->
            assertTrue("zh $name is blank", text.isNotBlank())
        }
    }

    @Test
    fun `every declared key resolves to exactly one resource kind in both full locales`() {
        val pluralName = "deviceinfo_copy_subtitle_ready"
        val expectedStrings = DeviceInfoCopyKey.entries
            .filter { it != DeviceInfoCopyKey.SUBTITLE_READY }
            .map { "deviceinfo_copy_${it.name.lowercase()}" }
            .toSet()
        val allNames = DeviceInfoCopyKey.entries.map { "deviceinfo_copy_${it.name.lowercase()}" }.toSet()

        assertEquals(52, allNames.size)
        assertEquals(expectedStrings, defaultResources.strings.keys)
        assertEquals(expectedStrings, zhResources.strings.keys)
        assertEquals(setOf(pluralName), defaultResources.plurals.keys)
        assertEquals(setOf(pluralName), zhResources.plurals.keys)
        assertFalse(pluralName in defaultResources.strings)
        assertEquals(expectedStrings + pluralName, allNames)
    }

    @Test
    fun `every string has no placeholders and both plural quantities have one sequential placeholder`() {
        listOf("default" to defaultResources, "zh" to zhResources).forEach { (locale, resources) ->
            resources.strings.forEach { (name, text) ->
                assertPlaceholders("$locale:$name", text, 0)
            }
            resources.plurals.getValue("deviceinfo_copy_subtitle_ready").items.forEach { (quantity, text) ->
                assertPlaceholders("$locale:plural[$quantity]", text, 1)
            }
        }
    }

    @Test
    fun `carried partial locales contain only source identical strings without plurals or placeholders`() {
        val defaultNames = defaultResources.strings.keys
        val partialLocales = listOf(
            "values-ar",
            "values-ja",
            "values-ko",
            "values-pt-rBR",
            "values-th",
            "values-uk",
            "values-vi",
            "values-zh-rTW",
        )

        partialLocales.forEach { locale ->
            val resources = parse(resourceFile(locale))
            assertTrue("$locale has plurals", resources.plurals.isEmpty())
            assertEquals(defaultNames.size - 12, resources.strings.size)
            assertTrue("$locale has unknown keys", defaultNames.containsAll(resources.strings.keys))
            resources.strings.forEach { (name, text) ->
                assertTrue("$locale:$name is blank", text.isNotBlank())
                assertPlaceholders("$locale:$name", text, 0)
            }
        }
    }

    private fun assertPlaceholders(name: String, text: String, expectedArgs: Int) {
        assertTrue("$name must not be blank", text.isNotBlank())
        val found = PLACEHOLDER.findAll(text).map { it.groupValues[1].toInt() }.toList()
        val percentCount = text.count { it == '%' }
        assertEquals("$name has unexpected placeholders in: $text", (1..expectedArgs).toList(), found.sorted())
        assertEquals("$name must not contain unescaped percent signs: $text", found.size, percentCount)
    }

    private fun resourceFile(valuesDir: String): File {
        val relative = "feature/deviceinfo/ui/src/main/res/$valuesDir/strings.xml"
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val rooted = File(candidate, relative)
            if (rooted.isFile) return rooted
            if (candidate.name == "ui" && candidate.parentFile?.name == "deviceinfo") {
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

        val CANONICAL_ENGLISH_STRINGS: Map<String, String> = mapOf(
            "deviceinfo_copy_title" to "Device Info",
            "deviceinfo_copy_subtitle_loading" to "identity + build + android + runtime + display",
            "deviceinfo_copy_subtitle_failed" to "local device profile unavailable",
            "deviceinfo_copy_verdict_loading" to "Collecting local device profile",
            "deviceinfo_copy_verdict_failed" to "Device profile unavailable",
            "deviceinfo_copy_verdict_ready" to "Device profile collected",
            "deviceinfo_copy_summary_loading" to "This card is purely contextual and does not affect detector severity or ranking.",
            "deviceinfo_copy_summary_ready" to "This card is informational only. It gives you a fixed local profile snapshot to read alongside the detector cards above.",
            "deviceinfo_copy_error_collection_failed" to "Device info collection failed.",
            "deviceinfo_copy_error_unknown" to "Unknown error",
            "deviceinfo_copy_placeholder_pending" to "Pending",
            "deviceinfo_copy_placeholder_unavailable" to "Unavailable",
            "deviceinfo_copy_placeholder_error" to "Error",
            "deviceinfo_copy_loading_label" to "Loading",
            "deviceinfo_copy_error_reason_label" to "Reason",
            "deviceinfo_copy_section_identity" to "Identity",
            "deviceinfo_copy_section_build" to "Build",
            "deviceinfo_copy_section_android" to "Android",
            "deviceinfo_copy_section_runtime" to "Runtime",
            "deviceinfo_copy_section_context" to "Context",
            "deviceinfo_copy_label_android" to "Android",
            "deviceinfo_copy_label_brand" to "Brand",
            "deviceinfo_copy_label_model" to "Model",
            "deviceinfo_copy_label_sdk" to "SDK",
            "deviceinfo_copy_label_manufacturer" to "Manufacturer",
            "deviceinfo_copy_label_device" to "Device",
            "deviceinfo_copy_label_product" to "Product",
            "deviceinfo_copy_label_board" to "Board",
            "deviceinfo_copy_label_hardware" to "Hardware",
            "deviceinfo_copy_label_bootloader" to "Bootloader",
            "deviceinfo_copy_label_fingerprint" to "Fingerprint",
            "deviceinfo_copy_label_build_id" to "Build ID",
            "deviceinfo_copy_label_incremental" to "Incremental",
            "deviceinfo_copy_label_build_type" to "Build type",
            "deviceinfo_copy_label_tags" to "Tags",
            "deviceinfo_copy_label_build_user" to "Build user",
            "deviceinfo_copy_label_build_host" to "Build host",
            "deviceinfo_copy_label_release" to "Release",
            "deviceinfo_copy_label_codename" to "Codename",
            "deviceinfo_copy_label_security_patch" to "Security patch",
            "deviceinfo_copy_label_preview_sdk" to "Preview SDK",
            "deviceinfo_copy_label_primary_abi" to "Primary ABI",
            "deviceinfo_copy_label_abi_list" to "ABI list",
            "deviceinfo_copy_label_32_bit_abis" to "32-bit ABIs",
            "deviceinfo_copy_label_64_bit_abis" to "64-bit ABIs",
            "deviceinfo_copy_label_kernel" to "Kernel",
            "deviceinfo_copy_label_locale" to "Locale",
            "deviceinfo_copy_label_time_zone" to "Time zone",
            "deviceinfo_copy_label_resolution" to "Resolution",
            "deviceinfo_copy_label_density" to "Density",
            "deviceinfo_copy_label_refresh_rate" to "Refresh rate",
        )
    }
}
