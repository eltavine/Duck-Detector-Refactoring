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

package com.eltavine.duckdetector.features.selinux.ui.copy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/** Guards English/zh-rCN parity, placeholders, plural items and Android escaping for SELinux copy. */
class SelinuxCopyResourceParityTest {

    private data class ResourceBundle(
        val strings: Map<String, String>,
        val plurals: Map<String, Map<String, String>>,
    )

    private val placeholder = Regex("""%(\d+)\$([sd])""")

    @Test fun englishAndSimplifiedChineseShipTheSameKeySets() {
        val english = copyFiles("values")
        val chinese = copyFiles("values-zh-rCN")
        assertEquals(9, english.size)
        assertEquals(9, chinese.size)
        val englishByName = english.associateBy { it.name }
        val chineseByName = chinese.associateBy { it.name }
        assertEquals(englishByName.keys, chineseByName.keys)
        var strings = 0
        var plurals = 0
        englishByName.forEach { (name, file) ->
            val en = parse(file)
            val zh = parse(chineseByName.getValue(name))
            assertEquals("string keys differ in $name", en.strings.keys, zh.strings.keys)
            assertEquals("plural keys differ in $name", en.plurals.keys, zh.plurals.keys)
            en.strings.forEach { (key, enText) ->
                val zhText = zh.strings.getValue(key)
                assertValidText(name, key, enText)
                assertValidText(name, key, zhText)
                assertEquals("placeholder mismatch in $name:$key", signature(enText), signature(zhText))
            }
            en.plurals.forEach { (key, enItems) ->
                val zhItems = zh.plurals.getValue(key)
                assertTrue("English plural $name:$key needs one and other", "one" in enItems && "other" in enItems)
                assertTrue("Chinese plural $name:$key needs other", "other" in zhItems)
                val enSignature = signature(enItems.getValue("other"))
                enItems.forEach { (quantity, text) ->
                    assertValidText(name, "$key[$quantity]", text)
                    assertEquals("English plural $name:$key must share placeholders", enSignature, signature(text))
                }
                zhItems.forEach { (quantity, text) ->
                    assertValidText(name, "$key[$quantity]", text)
                    assertEquals("Chinese plural $name:$key must share placeholders", enSignature, signature(text))
                }
            }
            strings += en.strings.size
            plurals += en.plurals.size
            if (name == "values/selinux_copy_rows.xml") {
                assertEquals(setOf("one", "other"), en.plurals.getValue("selinux_copy_audit_hit_count").keys)
                assertTrue("other" in zh.plurals.getValue("selinux_copy_audit_hit_count"))
            }
        }
        assertEquals(680, strings)
        assertEquals(1, plurals)
    }

    @Test fun allCopyPlaceholdersUseStringArgumentsThatMatchTheCoreResolver() {
        val seen = mutableSetOf<String>()
        copyFiles("values").forEach { file ->
            val en = parse(file)
            en.strings.forEach { (key, text) ->
                if (placeholder.containsMatchIn(text)) {
                    assertTrue("duplicate placeholder owner $key", seen.add(key))
                    assertTrue("non-string placeholder in $key: $text", !text.contains(Regex("""%\d+\${'$'}d""")))
                }
            }
            en.plurals.forEach { (key, items) ->
                if (items.values.any { placeholder.containsMatchIn(it) }) {
                    assertTrue("duplicate plural placeholder owner $key", seen.add(key))
                }
            }
        }
        assertTrue("at least one parameterized string expected", seen.isNotEmpty())
    }

    @Test fun copyFilesContainOnlyTheOwnedCopyNamespace() {
        val keys = mutableSetOf<String>()
        copyFiles("values").forEach { file ->
            val bundle = parse(file)
            keys += bundle.strings.keys
            keys += bundle.plurals.keys
        }
        assertEquals(681, keys.size)
        assertTrue(keys.all { it.startsWith("selinux_copy_") })
        assertFalse(keys.any { it.startsWith("selinux_section_") })
    }

    @Test fun eightLocalesCarryOnlyTheVerifiedLegacySectionTranslations() {
        val sectionKeys = listOf(
            "selinux_copy_security_state", "selinux_copy_impact", "selinux_copy_detection_methods",
            "selinux_copy_policy_analysis", "selinux_copy_audit_integrity",
            "selinux_copy_device_info", "selinux_copy_reference",
        )
        val expected = mapOf(
            "ar" to listOf(
                "حالة الأمان", "التأثير", "طرق الكشف", "تحليل السياسة",
                "سلامة التدقيق", "معلومات الجهاز", "المراجع",
            ),
            "ja" to listOf(
                "セキュリティ状態", "影響", "検出方法", "ポリシー分析",
                "監査の整合性", "端末情報", "参考資料",
            ),
            "ko" to listOf(
                "보안 상태", "영향", "탐지 방법", "정책 분석",
                "감사 무결성", "기기 정보", "참고 자료",
            ),
            "pt-rBR" to listOf(
                "Estado de segurança", "Impacto", "Métodos de detecção", "Análise de política",
                "Integridade de auditoria", "Informações do dispositivo", "Referência",
            ),
            "th" to listOf(
                "สถานะความปลอดภัย", "ผลกระทบ", "วิธีการตรวจจับ", "การวิเคราะห์นโยบาย",
                "ความสมบูรณ์ของการตรวจสอบบันทึก", "ข้อมูลอุปกรณ์", "เอกสารอ้างอิง",
            ),
            "uk" to listOf(
                "Стан безпеки", "Вплив", "Методи виявлення", "Аналіз політики",
                "Цілісність аудиту", "Інформація про пристрій", "Довідка",
            ),
            "vi" to listOf(
                "Trạng thái bảo mật", "Tác động", "Phương pháp phát hiện", "Phân tích chính sách",
                "Tính toàn vẹn của nhật ký kiểm toán", "Thông tin thiết bị", "Tài liệu tham khảo",
            ),
            "zh-rTW" to listOf(
                "安全狀態", "影響", "偵測方法", "策略分析",
                "審計完整性", "裝置資訊", "參考資料",
            ),
        )
        assertEquals(8, expected.size)
        expected.forEach { (locale, translations) ->
            val file = File(resRoot(), "values-$locale/strings.xml")
            assertTrue("missing legacy section translations $file", file.isFile)
            val bundle = parse(file)
            assertTrue("$locale legacy section file must not define plurals", bundle.plurals.isEmpty())
            assertEquals("$locale legacy section keys", sectionKeys, bundle.strings.keys.toList())
            assertEquals("$locale legacy section translations", translations, sectionKeys.map { bundle.strings.getValue(it) })
            translations.forEach { assertTrue("$locale legacy section text must not be blank", it.isNotBlank()) }
        }
    }

    @Test fun noLegacySelinuxSectionResourceRemainsInAnyLocale() {
        val files = resRoot().walkTopDown().filter { it.isFile && it.extension == "xml" }.toList()
        assertTrue("expected SELinux resource XML files", files.isNotEmpty())
        files.forEach { file ->
            val bundle = parse(file)
            val where = "${file.parentFile.name}/${file.name}"
            assertFalse("legacy string remains in $where", bundle.strings.keys.any { it.startsWith("selinux_section_") })
            assertFalse("legacy plural remains in $where", bundle.plurals.keys.any { it.startsWith("selinux_section_") })
        }
    }

    private fun copyFiles(directory: String): List<File> {
        val dir = File(resRoot(), directory)
        assertTrue("missing resource directory $dir", dir.isDirectory)
        return dir.listFiles { f -> f.isFile && f.name.startsWith("selinux_copy_") && f.name.endsWith(".xml") }
            ?.sortedBy { it.name }.orEmpty()
    }

    private fun assertValidText(file: String, key: String, text: String) {
        assertTrue("blank copy in $file:$key", text.isNotBlank())
        assertFalse("unescaped apostrophe in $file:$key: $text", Regex("""(?<!\\)'""").containsMatchIn(text))
        assertFalse("unescaped quote in $file:$key: $text", Regex("""(?<!\\)"""").containsMatchIn(text))
    }

    private fun signature(text: String): List<String> {
        val found = placeholder.findAll(text).map { "${it.groupValues[1]}:${it.groupValues[2]}" }.toList()
        if (found.isEmpty()) return emptyList()
        val indexes = found.map { it.substringBefore(':').toInt() }
        assertEquals("placeholders must be numbered consecutively", (1..indexes.max()).toList(), indexes.sorted())
        assertEquals("placeholder numbered more than once", found.size, found.toSet().size)
        return found.sortedBy { it.substringBefore(':').toInt() }
    }

    private fun parse(file: File): ResourceBundle {
        val document = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = false }
            .newDocumentBuilder().parse(file)
        val strings = linkedMapOf<String, String>()
        val plurals = linkedMapOf<String, Map<String, String>>()
        val children = document.documentElement.childNodes
        for (index in 0 until children.length) {
            val element = children.item(index) as? Element ?: continue
            val name = element.getAttribute("name")
            when (element.tagName) {
                "string" -> assertTrue("duplicate string $name in ${file.name}", strings.put(name, element.textContent) == null)
                "plurals" -> {
                    val items = linkedMapOf<String, String>()
                    val itemNodes = element.childNodes
                    for (itemIndex in 0 until itemNodes.length) {
                        val item = itemNodes.item(itemIndex) as? Element ?: continue
                        if (item.tagName == "item") {
                            assertTrue("duplicate quantity in $name", items.put(item.getAttribute("quantity"), item.textContent) == null)
                        }
                    }
                    assertTrue("duplicate plurals $name", plurals.put(name, items) == null)
                }
            }
        }
        return ResourceBundle(strings, plurals)
    }

    private fun resRoot(): File {
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        while (dir != null) {
            val candidate = File(dir, "feature/selinux/ui/src/main/res")
            if (candidate.isDirectory) return candidate
            dir = dir.parentFile
        }
        error("Cannot locate feature/selinux/ui/src/main/res from ${System.getProperty("user.dir")}")
    }
}
