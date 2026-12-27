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

package com.eltavine.duckdetector.features.sui.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.sui.presentation.copy.SuiCopyKey
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SuiCopyCatalogTest {
    @Test
    fun `catalog binds the complete enum to distinct nonzero typed feature resources`() {
        assertEquals(SuiCopyKey.entries.toSet(), SuiCopyCatalog.keys)
        assertEquals(100, SuiCopyCatalog.size)
        val ids = SuiCopyKey.entries.map { key ->
            val entry = requireNotNull(SuiCopyCatalog[key]) { "Missing copy binding for $key" }
            assertEquals("$key resource kind", key in PLURAL_KEYS, entry is CopyEntry.Plural)
            when (entry) {
                is CopyEntry.Text -> entry.resourceId
                is CopyEntry.Plural -> entry.resourceId
            }.also { assertTrue("$key has a zero resource id", it != 0) }
        }
        assertEquals("Each key needs its own resource", ids.size, ids.toSet().size)
    }

    @Test
    fun `catalog source maps each enum key to the matching feature resource name`() {
        val source = locate("feature/sui/ui/src/main/kotlin/com/eltavine/duckdetector/features/sui/ui/copy/SuiCopyCatalog.kt").readText()
        val matches = COPY_BINDING.findAll(source).toList()
        val actual = matches.associate { match ->
            val (key, kind, type, name) = match.destructured
            key to "$kind:$type:$name"
        }
        val expected = SuiCopyKey.entries.associate { key ->
            val plural = key in PLURAL_KEYS
            key.name to "${if (plural) "Plural" else "Text"}:${if (plural) "plurals" else "string"}:sui_copy_${key.name.lowercase()}"
        }
        assertEquals("duplicate or missing catalog bindings", expected.size, matches.size)
        assertEquals(expected, actual)
    }

    @Test
    fun `feature exports the typed catalog and card root resolves through the copy scope`() {
        val feature = source("feature/sui/ui/src/main/kotlin/com/eltavine/duckdetector/features/sui/ui/SuiDetectorFeature.kt")
        val card = source("feature/sui/ui/src/main/kotlin/com/eltavine/duckdetector/features/sui/ui/card/SuiDetectorCard.kt")
        assertTrue(feature.contains("CardDetectorFeature("))
        assertTrue(feature.contains("detector = SuiDetector"))
        assertTrue(feature.contains("copyCatalog = SuiCopyCatalog"))
        assertTrue(card.contains("LocalDetectorCopyScope provides DetectorCopyScope.Resolved"))
        assertTrue(card.contains("copy.title.resolve()"))
        listOf("stringResource(", "pluralStringResource(", "localizeDetectorCopy(", "R.string.", "R.plurals.", "TextArg.Raw")
            .forEach { assertFalse("SuiDetectorCard must not use $it", card.contains(it)) }
    }

    @Test
    fun `every copy key is referenced by the JVM presentation mappers`() {
        val directory = locate("feature/sui/presentation/src/main/kotlin")
        val used = directory.walkTopDown()
            .filter { it.isFile && it.extension == "kt" && it.name != "SuiCopyKey.kt" }
            .flatMap { KEY_REFERENCE.findAll(it.readText()).map { match -> match.groupValues[1] } }
            .toSet()
        assertEquals(SuiCopyKey.entries.map { it.name }.toSet(), used)
        assertEquals(100, used.size)
    }

    @Test
    fun `default and simplified chinese resources define all keys with matching typed ids and placeholders`() {
        assertCompleteLocale("values")
        assertCompleteLocale("values-zh-rCN")
        val default = readResources("values")
        val chinese = readResources("values-zh-rCN")
        assertEquals(
            "No Sui-specific evidence was observed. Hidden or unsupported runtimes may not be visible.",
            default.strings.getValue("sui_copy_summary_no_evidence").value,
        )
        assertEquals("%1\$s; elapsedMs=%2\$s", default.strings.getValue("sui_copy_detail_elapsed_suffix").value)
        assertEquals(
            "观察到 Sui 特有的痕迹；这些痕迹本身并不能证明服务正在运行。",
            chinese.strings.getValue("sui_copy_summary_artifact").value,
        )
        assertEquals(
            "Sui 配对 AB/BA 内核时序（实验性）",
            chinese.strings.getValue("sui_copy_label_paired_kernel_timing").value,
        )
        assertEquals("%1\$s；已耗时 %2\$s 毫秒", chinese.strings.getValue("sui_copy_detail_elapsed_suffix").value)
    }

    @Test
    fun `plural resources use only supported quantities and placeholders in each locale`() {
        val default = readResources("values")
        val chinese = readResources("values-zh-rCN")
        for (name in PLURAL_NAMES) {
            assertEquals("default $name quantities", setOf("one", "other"), default.plurals.getValue(name).items.keys)
            assertEquals("zh-CN $name quantities", setOf("other"), chinese.plurals.getValue(name).items.keys)
        }
        for ((locale, resources) in listOf("values" to default, "values-zh-rCN" to chinese)) {
            for ((name, plural) in resources.plurals) {
                for ((quantity, copy) in plural.items) {
                    assertEquals("$locale/$name/$quantity placeholders", listOf("%1\$s"), placeholders(name, copy.value))
                }
            }
        }
    }

    @Test
    fun `zh-TW contains only audited section copy and no other translated locale is shipped`() {
        val res = locate("feature/sui/ui/src/main/res")
        assertEquals(setOf("values", "values-zh-rCN", "values-zh-rTW"), res.listFiles().orEmpty().filter { it.isDirectory }.map { it.name }.toSet())
        val taiwan = readResources("values-zh-rTW")
        val expected = mapOf(
            "sui_copy_section_binder" to "Binder 服務",
            "sui_copy_section_timing" to "Binder 時序",
            "sui_copy_section_mounts" to "掛載",
            "sui_copy_section_files" to "檔案痕跡",
            "sui_copy_section_process" to "程序痕跡",
            "sui_copy_section_packages" to "應用程式套件",
            "sui_copy_section_environment" to "執行環境",
            "sui_copy_section_diagnostics" to "診斷",
            "sui_copy_section_coverage" to "檢測涵蓋情況",
        )
        assertTrue("zh-TW must not contain mistyped plurals", taiwan.plurals.isEmpty())
        assertEquals(expected, taiwan.strings.mapValues { it.value.value })
        val default = readResources("values").strings
        for ((name, copy) in taiwan.strings) {
            assertEquals("zh-TW/$name placeholder positions", placeholders(name, default.getValue(name).value), placeholders(name, copy.value))
        }
    }

    @Test
    fun `raw XML decoding understands android apostrophe backslash and control escapes`() {
        assertEquals("it's \\ \"q\"\n\t%1\$s", decodeAndroid("it\\'s \\\\ \\\"q\\\"\\n\\t%1\$s"))
    }

    private fun assertCompleteLocale(locale: String) {
        val resources = readResources(locale)
        val expectedStrings = SuiCopyKey.entries.filterNot { it in PLURAL_KEYS }.map(::resourceName).toSet()
        val expectedPlurals = PLURAL_KEYS.map(::resourceName).toSet()
        assertEquals("$locale has an incomplete or extra string key set", expectedStrings, resources.strings.keys)
        assertEquals("$locale has an incomplete or extra plural key set", expectedPlurals, resources.plurals.keys)
        assertEquals("$locale string count", 98, resources.strings.size)
        assertEquals("$locale plural count", 2, resources.plurals.size)
        assertEquals("Every copy key must be emitted exactly once", 100, resources.strings.size + resources.plurals.size)
        for (key in SuiCopyKey.entries) {
            val name = resourceName(key)
            val arity = ARITY[key] ?: 0
            val expectedTokens = (1..arity).map { "%$it\$s" }
            val copies = resources.strings[name]?.let { listOf(it) }
                ?: resources.plurals.getValue(name).items.values.toList()
            for (copy in copies) {
                assertTrue("$locale/$name must not be blank", copy.value.isNotBlank())
                assertEquals("$locale/$name placeholder positions", expectedTokens, placeholders(name, copy.value))
            }
        }
    }

    private fun resourceName(key: SuiCopyKey): String = "sui_copy_${key.name.lowercase()}"

    private fun placeholders(name: String, value: String): List<String> {
        val found = FORMAT.findAll(value).map { it.value }.toList()
        val remainder = FORMAT.replace(value, "")
        assertFalse("$name contains an unpositioned or unsupported format specifier", remainder.contains('%'))
        return found
    }

    private fun readResources(locale: String): Resources {
        val file = locate("feature/sui/ui/src/main/res/$locale/strings.xml")
        val raw = file.readText()
        assertApostrophesEscaped(locale, raw)
        val strings = STRING.findAll(raw).associate { match ->
            val (name, content) = match.destructured
            name to CopyValue(content, decodeAndroid(content))
        }
        val plurals = PLURAL.findAll(raw).associate { match ->
            val (name, body) = match.destructured
            val items = ITEM.findAll(body).associate { item ->
                val (quantity, content) = item.destructured
                quantity to CopyValue(content, decodeAndroid(content))
            }
            name to PluralValue(items)
        }
        return Resources(strings, plurals)
    }

    private fun assertApostrophesEscaped(locale: String, raw: String) {
        raw.forEachIndexed { index, character ->
            if (character != '\'') return@forEachIndexed
            var precedingBackslashes = 0
            var cursor = index - 1
            while (cursor >= 0 && raw[cursor] == '\\') {
                precedingBackslashes++
                cursor--
            }
            assertEquals("$locale XML has an unescaped apostrophe at offset $index", 1, precedingBackslashes % 2)
        }
    }

    private fun decodeAndroid(raw: String): String = buildString {
        var index = 0
        while (index < raw.length) {
            val character = raw[index]
            if (character != '\\') {
                append(character)
                index++
                continue
            }
            val escaped = raw[index + 1]
            when (escaped) {
                '\\' -> append('\\')
                '\'' -> append('\'')
                '"' -> append('"')
                'n' -> append('\n')
                't' -> append('\t')
                'u' -> {
                    append(raw.substring(index + 2, index + 6).toInt(16).toChar())
                    index += 6
                    continue
                }
                else -> error("Unsupported Android resource escape \\$escaped")
            }
            index += 2
        }
    }

    private fun locate(relative: String): File {
        var directory = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (true) {
            val candidate = File(directory, relative)
            if (candidate.exists()) return candidate
            directory = directory.parentFile ?: error("Cannot locate $relative from ${System.getProperty("user.dir")}")
        }
    }

    private fun source(relative: String): String = locate(relative).readText()

    private data class CopyValue(val raw: String, val value: String)
    private data class PluralValue(val items: Map<String, CopyValue>)
    private data class Resources(val strings: Map<String, CopyValue>, val plurals: Map<String, PluralValue>)

    private companion object {
        val PLURAL_KEYS = setOf(SuiCopyKey.SUBTITLE_BINDER_COUNT, SuiCopyKey.SUBTITLE_ARTIFACT_COUNT)
        val PLURAL_NAMES = PLURAL_KEYS.map { "sui_copy_${it.name.lowercase()}" }.toSet()
        val ARITY = mapOf(
            SuiCopyKey.SUBTITLE_READY to 2,
            SuiCopyKey.SUBTITLE_BINDER_COUNT to 1,
            SuiCopyKey.SUBTITLE_ARTIFACT_COUNT to 1,
            SuiCopyKey.VALUE_COUNT to 1,
            SuiCopyKey.LABEL_ISOLATED_PREFIX to 1,
            SuiCopyKey.DETAIL_BROADCAST_REJECTED to 1,
            SuiCopyKey.DETAIL_SERVICE_DESCRIPTOR to 1,
            SuiCopyKey.DETAIL_UNEXPECTED_SERVICE_DESCRIPTOR to 1,
            SuiCopyKey.DETAIL_UNEXPECTED_ISOLATED_UID to 1,
            SuiCopyKey.DETAIL_INVALID_ISOLATED_RESULT_COUNT to 1,
            SuiCopyKey.DETAIL_COMPOSED_PAIR to 2,
            SuiCopyKey.DETAIL_ELAPSED_SUFFIX to 2,
            SuiCopyKey.DETAIL_ISOLATED_UID_PREFIX to 2,
        )
        val FORMAT = Regex("""%(\d+)\${'$'}s""")
        val STRING = Regex("""<string\s+name="([^"]+)"\s*>(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
        val PLURAL = Regex("""<plurals\s+name="([^"]+)"\s*>(.*?)</plurals>""", RegexOption.DOT_MATCHES_ALL)
        val ITEM = Regex("""<item\s+quantity="([^"]+)"\s*>(.*?)</item>""", RegexOption.DOT_MATCHES_ALL)
        val COPY_BINDING = Regex("""SuiCopyKey\.([A-Z0-9_]+)\s*->\s*CopyEntry\.(Text|Plural)\(R\.(string|plurals)\.([a-z0-9_]+)\)""")
        val KEY_REFERENCE = Regex("""SuiCopyKey\.([A-Z][A-Z0-9_]*)""")
    }
}
