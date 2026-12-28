/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *     http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.nativeroot.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.CopyResolver
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootCopyKey
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootNativeCopyKey
import java.io.File
import java.util.Locale
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

class NativeRootNativeCopyRenderTest {

    @Test
    fun `nested native detail renders through runtime envelope in English and simplified Chinese`() {
        val nativeVersion = UiText.Message(
            NativeRootNativeCopyKey.PRCTL_DETAIL_VERSION,
            listOf(TextArg.Literal("v2")),
        )
        val nativeDetail = UiText.Message(
            NativeRootNativeCopyKey.PRCTL_DETAIL_ALTERNATIVE,
            listOf(TextArg.Literal("2"), TextArg.Nested(nativeVersion)),
        )
        val envelope = UiText.Message(
            NativeRootCopyKey.M_SUPERKEY_DETAIL,
            listOf(TextArg.Nested(nativeDetail)),
        )

        val enResolver = TemplateResolver(templates(File("src/main/res/values")))
        val zhResolver = TemplateResolver(templates(File("src/main/res/values-zh-rCN")))
        val en = enResolver.resolve(envelope)
        val zh = zhResolver.resolve(envelope)

        assertTrue(en, en.contains("returned KernelSU version v2."))
        assertTrue(zh, zh.contains("返回了 KernelSU 版本 v2"))
        assertTrue(en.contains("prctl(0xDEADBEEF, 2)"))
        assertTrue(zh.contains("prctl(0xDEADBEEF, 2)"))
        assertNotEquals(en, zh)
        assertFalse(en.contains("%1\$s"))
        assertFalse(zh.contains("%1\$s"))
        assertFalse(en.contains("%2\$s"))
        assertFalse(zh.contains("%2\$s"))
    }

    @Test
    fun `raw literal evidence passes through native templates unchanged in both locales`() {
        val raw = "literal evidence /dev/pts/0 原样 %s {0}"
        val message = UiText.Message(
            NativeRootNativeCopyKey.PRCTL_DETAIL_VERSION,
            listOf(TextArg.Literal(raw)),
        )

        listOf("values", "values-zh-rCN").forEach { directory ->
            val rendered = TemplateResolver(templates(File("src/main/res", directory))).resolve(message)
            assertTrue(rendered, rendered.contains(raw))
            assertFalse(rendered.contains("%1\$s"))
        }
    }

    @Test
    fun `numeric argument template renders values in positional order`() {
        val message = UiText.Message(
            NativeRootNativeCopyKey.PRCTL_DETAIL_ALTERNATIVE,
            listOf(TextArg.Literal("cmd-7"), TextArg.Literal("ret-9")),
        )
        val en = TemplateResolver(templates(File("src/main/res/values"))).resolve(message)
        val zh = TemplateResolver(templates(File("src/main/res/values-zh-rCN"))).resolve(message)

        assertTrue(en, en.indexOf("cmd-7") < en.indexOf("ret-9"))
        assertTrue(zh, zh.indexOf("cmd-7") < zh.indexOf("ret-9"))
        assertFalse(en.contains("%1\$s") || en.contains("%2\$s"))
        assertFalse(zh.contains("%1\$s") || zh.contains("%2\$s"))
    }

    private class TemplateResolver(private val templates: Map<String, String>) : CopyResolver {
        override fun resolve(text: UiText): String = when (text) {
            is UiText.Literal -> text.value
            is UiText.Message -> format(templates.getValue(keyName(text.key)), text.args)
            is UiText.Plural -> format(templates.getValue(keyName(text.key)), text.args)
        }

        private fun format(template: String, args: List<TextArg>): String {
            val resolved = args.map { arg ->
                when (arg) {
                    is TextArg.Literal -> arg.value
                    is TextArg.Nested -> resolve(arg.text)
                    is TextArg.Count -> arg.value.toString()
                }
            }
            return String.format(Locale.ROOT, template, *resolved.toTypedArray())
        }

        private fun keyName(key: CopyKey): String = when (key) {
            is NativeRootNativeCopyKey -> "nativeroot_native_copy_${key.name.lowercase()}"
            is NativeRootCopyKey -> "nativeroot_copy_${key.name.lowercase()}"
            else -> error("unexpected key $key")
        }
    }

    private fun templates(directory: File): Map<String, String> {
        val result = linkedMapOf<String, String>()
        listOf("strings.xml", "nativeroot_runtime_copy.xml", "nativeroot_native_copy.xml").forEach { fileName ->
            val document = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File(directory, fileName))
            val children = document.documentElement.childNodes
            for (index in 0 until children.length) {
                val element = children.item(index) as? Element ?: continue
                val name = element.getAttribute("name")
                if (name.startsWith("nativeroot_copy_") || name.startsWith("nativeroot_native_copy_")) {
                    result[name] = element.textContent
                }
            }
        }
        return result
    }
}
