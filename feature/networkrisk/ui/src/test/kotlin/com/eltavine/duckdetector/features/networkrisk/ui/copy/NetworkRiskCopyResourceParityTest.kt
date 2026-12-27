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

package com.eltavine.duckdetector.features.networkrisk.ui.copy

import com.eltavine.duckdetector.features.networkrisk.presentation.copy.NetworkRiskCopyKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class NetworkRiskCopyResourceParityTest {

    private val defaultResources = parse(resourceFile("values"))
    private val zhResources = parse(resourceFile("values-zh-rCN"))

    @Test
    fun `default english resources contain every network risk copy key and no stale keys`() {
        val expected = NetworkRiskCopyKey.entries
            .map { "networkrisk_copy_${it.name.lowercase()}" }
            .toSet()

        val actualStrings = defaultResources.strings.keys.filter { it.startsWith(KEY_PREFIX + "_copy_") }.toSet()
        val actualPlurals = defaultResources.plurals.keys.filter { it.startsWith(KEY_PREFIX + "_copy_") }.toSet()
        assertEquals(103, expected.size)
        assertEquals(5, PLURAL_KEYS.size)
        assertEquals(expected, actualStrings + actualPlurals)
        assertEquals(expected - PLURAL_NAMES, actualStrings)
        assertEquals(PLURAL_NAMES, actualPlurals)
    }

    @Test
    fun `zh rCN defines exactly the same network risk copy keys and plural items as default english`() {
        assertEquals(defaultResources.strings.keys, zhResources.strings.keys)
        assertEquals(defaultResources.plurals.keys, zhResources.plurals.keys)
        defaultResources.plurals.keys.forEach { name ->
            assertEquals(
                "zh:$name plural item keys differ",
                defaultResources.plurals.getValue(name).items.keys,
                zhResources.plurals.getValue(name).items.keys,
            )
        }
    }

    @Test
    fun `every string and translation uses sequential typed placeholders matching its expected args`() {
        NetworkRiskCopyKey.entries.forEach { key ->
            val name = "networkrisk_copy_${key.name.lowercase()}"
            val expectedArgs = EXPECTED_ARGS.getValue(key)
            if (key in PLURAL_KEYS) {
                val plural = defaultResources.plurals.getValue(name)
                assertEquals("$name must define one and other", setOf("one", "other"), plural.items.keys)
                plural.items.forEach { (quantity, text) ->
                    assertPlaceholders("$name[$quantity]", text, expectedArgs)
                    assertNotBlank("$name[$quantity]", text)
                }
                zhResources.plurals.getValue(name).items.forEach { (quantity, text) ->
                    assertPlaceholders("zh:$name[$quantity]", text, expectedArgs)
                    assertNotBlank("zh:$name[$quantity]", text)
                }
            } else {
                assertTrue("$name must be a string resource", name in defaultResources.strings)
                assertTrue("zh:$name must be a string resource", name in zhResources.strings)
                assertPlaceholders(name, defaultResources.strings.getValue(name), expectedArgs)
                assertPlaceholders("zh:$name", zhResources.strings.getValue(name), expectedArgs)
                assertNotBlank(name, defaultResources.strings.getValue(name))
                assertNotBlank("zh:$name", zhResources.strings.getValue(name))
            }
        }
    }

    @Test
    fun `placeholder counts cover every key in the contract`() {
        assertEquals(NetworkRiskCopyKey.entries.toSet(), EXPECTED_ARGS.keys)
        assertEquals(103, EXPECTED_ARGS.size)
        assertEquals(5, defaultResources.plurals.size)
        assertEquals(98, defaultResources.strings.size)
        assertEquals(98, zhResources.strings.size)
    }

    @Test
    fun `localized translations differ from english wherever the source contains wording`() {
        NetworkRiskCopyKey.entries.forEach { key ->
            val name = "networkrisk_copy_${key.name.lowercase()}"
            if (key == NetworkRiskCopyKey.MODULE_NAME_BOX4MAGISK || key == NetworkRiskCopyKey.MODULE_NAME_BOX_FOR_ROOT) {
                return@forEach
            }
            val english = if (key in PLURAL_KEYS) {
                defaultResources.plurals.getValue(name).items.getValue("other")
            } else {
                defaultResources.strings.getValue(name)
            }
            val chinese = if (key in PLURAL_KEYS) {
                zhResources.plurals.getValue(name).items.getValue("other")
            } else {
                zhResources.strings.getValue(name)
            }
            val wording = PLACEHOLDER.replace(english, "")
            if (wording.none { it in 'A'..'Z' || it in 'a'..'z' }) return@forEach
            assertTrue("$name zh-rCN must contain localized text", chinese != english)
            assertTrue("$name zh-rCN must contain CJK text", chinese.any { it in '\u4e00'..'\u9fff' })
        }
    }

    private fun assertNotBlank(name: String, text: String) {
        assertTrue("$name must not be blank", text.isNotBlank())
    }

    private fun assertPlaceholders(name: String, text: String, expectedArgs: Int) {
        val found = PLACEHOLDER.findAll(text).map { it.groupValues[1].toInt() to it.groupValues[2] }.toList()
        assertEquals(
            "$name has unexpected placeholder positions in: $text",
            (1..expectedArgs).toList(),
            found.map { it.first }.sorted(),
        )
        assertTrue(
            "$name placeholders must be string-typed because TextArg.Count is preformatted: $text",
            found.all { it.second == "s" },
        )
        assertEquals(
            "$name must not contain unescaped percent signs: $text",
            found.size,
            text.count { it == '%' },
        )
    }

    private fun resourceFile(valuesDir: String): File {
        val relative = "feature/networkrisk/ui/src/main/res/$valuesDir/strings.xml"
        var candidate: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        val visited = mutableSetOf<File>()
        while (candidate != null && visited.add(candidate)) {
            val rooted = File(candidate, relative)
            if (rooted.isFile) return rooted
            if (candidate.name == "ui" && candidate.parentFile?.name == "networkrisk") {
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
        const val KEY_PREFIX = "networkrisk"
        val PLURAL_KEYS = setOf(
            NetworkRiskCopyKey.EXCLUSION_COUNT,
            NetworkRiskCopyKey.ROUTE_SUMMARY,
            NetworkRiskCopyKey.CLIENT_PACKAGE_MATCH_COUNT,
            NetworkRiskCopyKey.VISIBLE_NETWORKS_VALUE,
            NetworkRiskCopyKey.SAMPLE_CONSISTENCY_DETAIL,
        )
        val PLURAL_NAMES = PLURAL_KEYS.map { "networkrisk_copy_${it.name.lowercase()}" }.toSet()
        val STRING = Regex("""<string\s+name="([^"]+)"[^>]*>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
        val PLURAL = Regex("""<plurals\s+name="([^"]+)"[^>]*>(.*?)</plurals>""", RegexOption.DOT_MATCHES_ALL)
        val ITEM = Regex("""<item\s+quantity="([^"]+)"[^>]*>(.*?)</item>""", RegexOption.DOT_MATCHES_ALL)
        val PLACEHOLDER = Regex("""%(\d+)[$]([sd])""")
        val EXPECTED_ARGS: Map<NetworkRiskCopyKey, Int> = mapOf(
            NetworkRiskCopyKey.PROXY_STATIC to 2,
            NetworkRiskCopyKey.EXCLUSION_COUNT to 1,
            NetworkRiskCopyKey.ROUTE_SUMMARY to 4,
            NetworkRiskCopyKey.CLIENT_PACKAGE_MATCH_COUNT to 1,
            NetworkRiskCopyKey.VISIBLE_NETWORKS_VALUE to 2,
            NetworkRiskCopyKey.VALUE_WITH_LOCAL_HANDLE to 2,
            NetworkRiskCopyKey.TRANSPORTS_VALUE to 2,
            NetworkRiskCopyKey.INTERFACE_VALUE to 3,
            NetworkRiskCopyKey.JVM_PROXY_VALUE to 2,
            NetworkRiskCopyKey.ROW_NETWORK_TRANSPORTS to 1,
            NetworkRiskCopyKey.ROW_NETWORK_INTERFACE to 1,
            NetworkRiskCopyKey.ROW_NETWORK_LINK_PROXY to 1,
            NetworkRiskCopyKey.ROW_NETWORK_PRIVATE_DNS to 1,
            NetworkRiskCopyKey.ROW_MODULE_DEPLOYMENT_TRACE to 1,
            NetworkRiskCopyKey.ROW_MODULE_SERVICE_RESPONSE to 1,
            NetworkRiskCopyKey.ROW_MODULE_TRAFFIC_EFFECT to 1,
            NetworkRiskCopyKey.DETAIL_CALLER_DEFAULT_NETWORK to 1,
            NetworkRiskCopyKey.DETAIL_PROCESS_BINDING to 1,
            NetworkRiskCopyKey.DETAIL_VISIBLE_NETWORKS to 1,
            NetworkRiskCopyKey.DETAIL_NETWORK_TRANSPORTS to 2,
            NetworkRiskCopyKey.DETAIL_NETWORK_INTERFACE to 2,
            NetworkRiskCopyKey.DETAIL_DEFAULT_HTTP_PROXY to 1,
            NetworkRiskCopyKey.DETAIL_JVM_HTTP_PROXY to 1,
            NetworkRiskCopyKey.DETAIL_NETWORK_LINK_PROXY to 1,
            NetworkRiskCopyKey.DETAIL_PRIVATE_DNS to 2,
            NetworkRiskCopyKey.DETAIL_PACKAGE_VISIBILITY to 1,
            NetworkRiskCopyKey.DETAIL_CLIENT to 5,
            NetworkRiskCopyKey.DETAIL_MODULE_DEPLOYMENT to 2,
            NetworkRiskCopyKey.SAMPLE_CONSISTENCY_DETAIL to 3,
        ) + NetworkRiskCopyKey.entries.filter { key ->
            key !in setOf(
                NetworkRiskCopyKey.PROXY_STATIC,
                NetworkRiskCopyKey.EXCLUSION_COUNT,
                NetworkRiskCopyKey.ROUTE_SUMMARY,
                NetworkRiskCopyKey.CLIENT_PACKAGE_MATCH_COUNT,
                NetworkRiskCopyKey.VISIBLE_NETWORKS_VALUE,
                NetworkRiskCopyKey.VALUE_WITH_LOCAL_HANDLE,
                NetworkRiskCopyKey.TRANSPORTS_VALUE,
                NetworkRiskCopyKey.INTERFACE_VALUE,
                NetworkRiskCopyKey.JVM_PROXY_VALUE,
                NetworkRiskCopyKey.ROW_NETWORK_TRANSPORTS,
                NetworkRiskCopyKey.ROW_NETWORK_INTERFACE,
                NetworkRiskCopyKey.ROW_NETWORK_LINK_PROXY,
                NetworkRiskCopyKey.ROW_NETWORK_PRIVATE_DNS,
                NetworkRiskCopyKey.ROW_MODULE_DEPLOYMENT_TRACE,
                NetworkRiskCopyKey.ROW_MODULE_SERVICE_RESPONSE,
                NetworkRiskCopyKey.ROW_MODULE_TRAFFIC_EFFECT,
                NetworkRiskCopyKey.DETAIL_CALLER_DEFAULT_NETWORK,
                NetworkRiskCopyKey.DETAIL_PROCESS_BINDING,
                NetworkRiskCopyKey.DETAIL_VISIBLE_NETWORKS,
                NetworkRiskCopyKey.DETAIL_NETWORK_TRANSPORTS,
                NetworkRiskCopyKey.DETAIL_NETWORK_INTERFACE,
                NetworkRiskCopyKey.DETAIL_DEFAULT_HTTP_PROXY,
                NetworkRiskCopyKey.DETAIL_JVM_HTTP_PROXY,
                NetworkRiskCopyKey.DETAIL_NETWORK_LINK_PROXY,
                NetworkRiskCopyKey.DETAIL_PRIVATE_DNS,
                NetworkRiskCopyKey.DETAIL_PACKAGE_VISIBILITY,
                NetworkRiskCopyKey.DETAIL_CLIENT,
                NetworkRiskCopyKey.DETAIL_MODULE_DEPLOYMENT,
                NetworkRiskCopyKey.SAMPLE_CONSISTENCY_DETAIL,
            )
        }.associateWith { 0 }
    }
}
