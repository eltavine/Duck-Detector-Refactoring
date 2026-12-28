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

package com.eltavine.duckdetector.ui.scan.history

import com.eltavine.duckdetector.R
import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.ui.scan.history.copy.ScanHistoryCopyCatalog
import com.eltavine.duckdetector.ui.scan.history.copy.ScanHistoryCopyKey
import com.eltavine.duckdetector.ui.scan.history.copy.ScanHistoryFailureCopyMapper
import java.io.File
import java.util.Locale
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanHistoryFailureCopyTest {
    private val resourceNames = mapOf(
        ScanHistoryCopyKey.SAVE_FAILED to "scan_history_copy_save_failed",
        ScanHistoryCopyKey.SAVE_FAILED_WITH_DETAIL to "scan_history_copy_save_failed_with_detail",
        ScanHistoryCopyKey.LOAD_FAILED to "scan_history_copy_load_failed",
        ScanHistoryCopyKey.LOAD_FAILED_WITH_DETAIL to "scan_history_copy_load_failed_with_detail",
        ScanHistoryCopyKey.CREATE_DIRECTORY_FAILED to "scan_history_copy_create_directory_failed",
        ScanHistoryCopyKey.CREATE_DIRECTORY_FAILED_WITH_DETAIL to
            "scan_history_copy_create_directory_failed_with_detail",
    )
    private val expectedIds = mapOf(
        ScanHistoryCopyKey.SAVE_FAILED to R.string.scan_history_copy_save_failed,
        ScanHistoryCopyKey.SAVE_FAILED_WITH_DETAIL to R.string.scan_history_copy_save_failed_with_detail,
        ScanHistoryCopyKey.LOAD_FAILED to R.string.scan_history_copy_load_failed,
        ScanHistoryCopyKey.LOAD_FAILED_WITH_DETAIL to R.string.scan_history_copy_load_failed_with_detail,
        ScanHistoryCopyKey.CREATE_DIRECTORY_FAILED to R.string.scan_history_copy_create_directory_failed,
        ScanHistoryCopyKey.CREATE_DIRECTORY_FAILED_WITH_DETAIL to
            R.string.scan_history_copy_create_directory_failed_with_detail,
    )
    private val cases = listOf(
        Triple(
            ScanHistoryFailureKind.SAVE,
            ScanHistoryCopyKey.SAVE_FAILED,
            ScanHistoryCopyKey.SAVE_FAILED_WITH_DETAIL,
        ),
        Triple(
            ScanHistoryFailureKind.LOAD,
            ScanHistoryCopyKey.LOAD_FAILED,
            ScanHistoryCopyKey.LOAD_FAILED_WITH_DETAIL,
        ),
        Triple(
            ScanHistoryFailureKind.CREATE_DIRECTORY,
            ScanHistoryCopyKey.CREATE_DIRECTORY_FAILED,
            ScanHistoryCopyKey.CREATE_DIRECTORY_FAILED_WITH_DETAIL,
        ),
    )
    private val english = loadResources("values")
    private val chinese = loadResources("values-zh-rCN")
    private val placeholder = Regex("""%(\d+)\${'$'}s""")

    @Test
    fun catalogBindsEveryKeyAndCauseToItsOwnResource() {
        assertEquals(ScanHistoryCopyKey.entries.toSet(), ScanHistoryCopyCatalog.keys)
        assertEquals(ScanHistoryCopyKey.entries.size, ScanHistoryCopyCatalog.size)
        val resourceIds = ScanHistoryCopyKey.entries.map { key ->
            val entry = ScanHistoryCopyCatalog[key] as CopyEntry.Text
            assertEquals(expectedIds.getValue(key), entry.resourceId)
            assertTrue(entry.resourceId != 0)
            entry.resourceId
        }
        assertEquals(resourceIds.size, resourceIds.toSet().size)
        assertEquals(cases.map { it.first }.toSet(), ScanHistoryFailureKind.entries.toSet())
    }

    @Test
    fun mapperUsesCauseSpecificMessageAndKeepsRawDetailAsLiteral() {
        val detail = "  native: %1\$s / %2\$s / %s / \${value} \"'\\ 原因\n "
        for ((kind, withoutDetail, withDetail) in cases) {
            assertEquals(
                UiText.Message(withoutDetail),
                ScanHistoryFailureCopyMapper.failureCopy(ScanHistoryFailure(kind)),
            )
            assertEquals(
                UiText.Message(withDetail, listOf(TextArg.Literal(detail))),
                ScanHistoryFailureCopyMapper.failureCopy(ScanHistoryFailure(kind, detail)),
            )
            assertEquals(
                UiText.Message(withDetail, listOf(TextArg.Literal(""))),
                ScanHistoryFailureCopyMapper.failureCopy(ScanHistoryFailure(kind, "")),
            )
        }
    }

    @Test
    fun placeholdersAreCompleteInBothLocalesAndOnlyDetailVariantsTakeOneArgument() {
        for ((key, name) in resourceNames) {
            val enTemplate = english.getValue(name)
            val zhTemplate = chinese.getValue(name)
            val takesDetail = key.name.endsWith("_WITH_DETAIL")
            val expected = if (takesDetail) listOf("%1\$s") else emptyList()
            assertEquals("English placeholders for $name", expected, placeholders(enTemplate))
            assertEquals("Chinese placeholders for $name", expected, placeholders(zhTemplate))
            assertEquals("Stray percent in $name", expected.size, enTemplate.count { it == '%' })
            assertEquals("Stray percent in $name", expected.size, zhTemplate.count { it == '%' })
        }
    }

    @Test
    fun everyMessageIsLocalizedAndRawDiagnosticIsNeverTranslated() {
        val enResolver = resolver(english)
        val zhResolver = resolver(chinese)
        val detail = "  native: %1\$s / %2\$s / %s / \${value} \"'\\ 原因\n "
        for ((kind, withoutDetail, withDetail) in cases) {
            for (failure in listOf(
                ScanHistoryFailure(kind),
                ScanHistoryFailure(kind, detail),
                ScanHistoryFailure(kind, ""),
            )) {
                val message = ScanHistoryFailureCopyMapper.failureCopy(failure)
                val expectedKey = if (failure.rawDetail == null) withoutDetail else withDetail
                assertEquals(expectedKey, message.key)
                val renderedEnglish = enResolver.resolve(message)
                val renderedChinese = zhResolver.resolve(message)
                assertTrue(renderedEnglish.any { it in 'a'..'z' })
                assertTrue(renderedChinese.any { it.code in 0x4e00..0x9fff })
                assertNotEquals(renderedEnglish, renderedChinese)
                val rawDetail = failure.rawDetail
                if (rawDetail == null) {
                    assertFalse(renderedEnglish.contains("%"))
                    assertFalse(renderedChinese.contains("%"))
                } else {
                    assertTrue(renderedEnglish.contains(rawDetail))
                    assertTrue(renderedChinese.contains(rawDetail))
                    assertEquals(
                        String.format(
                            Locale.ROOT,
                            english.getValue(resourceNames.getValue(expectedKey)),
                            rawDetail,
                        ),
                        renderedEnglish,
                    )
                    assertEquals(
                        String.format(
                            Locale.ROOT,
                            chinese.getValue(resourceNames.getValue(expectedKey)),
                            rawDetail,
                        ),
                        renderedChinese,
                    )
                }
            }
        }
    }

    private fun resolver(resources: Map<String, String>): CopyResolver = CopyResolver { text ->
        when (text) {
            is UiText.Message -> {
                val key = text.key as? ScanHistoryCopyKey
                    ?: error("Unexpected copy key: ${text.key}")
                val entry = ScanHistoryCopyCatalog[key] as? CopyEntry.Text
                    ?: error("Missing text binding for $key")
                assertEquals(expectedIds.getValue(key), entry.resourceId)
                val template = resources.getValue(resourceNames.getValue(key))
                if (text.args.isEmpty()) {
                    template
                } else {
                    val arguments = text.args.map { argument ->
                        when (argument) {
                            is TextArg.Literal -> argument.value
                            is TextArg.Count -> argument.value.toString()
                            is TextArg.Nested -> error("Unexpected nested argument")
                        }
                    }.toTypedArray()
                    String.format(Locale.ROOT, template, *arguments)
                }
            }
            is UiText.Literal -> text.value
            is UiText.Plural -> error("Unexpected plural copy")
        }
    }

    private fun placeholders(template: String): List<String> =
        placeholder.findAll(template).map { it.value }.toList()

    private fun loadResources(qualifier: String): Map<String, String> {
        val relative = "src/main/res/$qualifier/strings.xml"
        val file = listOf(File(relative), File("app/$relative")).firstOrNull { it.isFile }
            ?: error("Cannot find $relative from ${File(".").absolutePath}")
        val factory = DocumentBuilderFactory.newInstance()
        val nodes = factory.newDocumentBuilder().parse(file).getElementsByTagName("string")
        val result = linkedMapOf<String, String>()
        for (index in 0 until nodes.length) {
            val node = nodes.item(index)
            result[node.attributes.getNamedItem("name").nodeValue] = node.textContent
        }
        return result
    }
}
