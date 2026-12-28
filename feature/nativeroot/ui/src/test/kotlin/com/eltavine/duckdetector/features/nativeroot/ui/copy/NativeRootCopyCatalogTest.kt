package com.eltavine.duckdetector.features.nativeroot.ui.copy

import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.nativeroot.presentation.copy.NativeRootCopyKey
import com.eltavine.duckdetector.features.nativeroot.ui.R
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

class NativeRootCopyCatalogTest {

    @Test
    fun `catalog binds every NativeRoot key exactly once`() {
        assertEquals(NativeRootCopyKey.entries.toSet(), NativeRootCopyCatalog.keys)
        assertEquals(NativeRootCopyKey.entries.size, NativeRootCopyCatalog.size)
    }

    @Test
    fun `every key binds its own resource with the matching kind`() {
        val stringIds = resourceNames(R.string::class.java)
        val pluralIds = resourceNames(R.plurals::class.java)
        val ids = mutableSetOf<Int>()
        NativeRootCopyKey.entries.forEach { key ->
            val entry = NativeRootCopyCatalog[key]
            assertNotNull("unbound key $key", entry)
            val expected = "nativeroot_copy_${key.name.lowercase()}"
            when (key) {
                in PLURAL_KEYS -> {
                    val resourceId = (entry as CopyEntry.Plural).resourceId
                    assertEquals(expected, pluralIds[resourceId])
                    assertTrue(ids.add(resourceId))
                }
                else -> {
                    val resourceId = (entry as CopyEntry.Text).resourceId
                    assertEquals(expected, stringIds[resourceId])
                    assertTrue(ids.add(resourceId))
                }
            }
        }
    }

    @Test
    fun `English and simplified Chinese resources cover every binding`() {
        val en = resources(File("src/main/res/values/strings.xml"))
        val zh = resources(File("src/main/res/values-zh-rCN/strings.xml"))
        assertEquals(NativeRootCopyKey.entries.size, en.size)
        assertEquals(en.keys, zh.keys)
        NativeRootCopyKey.entries.forEach { key ->
            val name = "nativeroot_copy_${key.name.lowercase()}"
            val isPlural = key in PLURAL_KEYS
            assertEquals("$name kind", if (isPlural) "plurals" else "string", en[name]?.kind)
            assertEquals(en[name]?.kind, zh[name]?.kind)
            val enText = en[name]!!.quantities
            val zhText = zh[name]!!.quantities
            assertEquals("$name quantities", enText.keys, zhText.keys)
            if (isPlural) {
                assertEquals(setOf("one", "other"), enText.keys)
                assertEquals(setOf("one", "other"), zhText.keys)
            }
            enText.forEach { (quantity, text) ->
                assertTrue("$name/$quantity blank", text.isNotBlank())
                assertTrue("$name/$quantity zh blank", zhText[quantity]!!.isNotBlank())
                assertEquals(
                    "$name/$quantity placeholder parity",
                    placeholders(text),
                    placeholders(zhText[quantity]!!),
                )
                val indexes = placeholderIndexes(text)
                assertEquals("$name/$quantity placeholder order", (1..indexes.size).toList(), indexes)
                assertTrue("$name/$quantity bare percent", !text.replace(PLACEHOLDER, "").contains("%"))
                assertEquals("$name/$quantity raw newline", -1, text.indexOf('\n'))
            }
        }
    }

    @Test
    fun `method rows for process and diagnostic probes bind dedicated resources`() {
        val bindings = mapOf(
            NativeRootCopyKey.METHOD_ROW_SELF_UIDS to R.string.nativeroot_copy_method_row_self_uids,
            NativeRootCopyKey.METHOD_ROW_PRIVILEGED_IDENTITY to R.string.nativeroot_copy_method_row_privileged_identity,
            NativeRootCopyKey.METHOD_ROW_SOCK_DIAG to R.string.nativeroot_copy_method_row_sock_diag,
            NativeRootCopyKey.METHOD_ROW_PAGE_PAIR to R.string.nativeroot_copy_method_row_page_pair,
        )
        assertEquals(bindings.size, bindings.values.toSet().size)
        bindings.forEach { (key, resourceId) ->
            val entry = NativeRootCopyCatalog[key]
            assertTrue("$key must bind a text entry", entry is CopyEntry.Text)
            assertEquals("$key resource", resourceId, (entry as CopyEntry.Text).resourceId)
        }
    }

    @Test
    fun `method rows for process and diagnostic probes are translated in English and simplified Chinese`() {
        val en = resources(File("src/main/res/values/strings.xml"))
        val zh = resources(File("src/main/res/values-zh-rCN/strings.xml"))
        val expected = mapOf(
            "nativeroot_copy_method_row_self_uids" to ("Process credentials" to "进程凭据"),
            "nativeroot_copy_method_row_privileged_identity" to ("Privileged package identity" to "特权包身份"),
            "nativeroot_copy_method_row_sock_diag" to ("Netlink diagnostic socket" to "Netlink 诊断套接字"),
            "nativeroot_copy_method_row_page_pair" to ("Isolated page residency (experimental)" to "隔离页驻留（实验性）"),
        )
        expected.forEach { (name, texts) ->
            assertEquals("$name en text", texts.first, en.getValue(name).quantities.getValue("other"))
            assertEquals("$name zh text", texts.second, zh.getValue(name).quantities.getValue("other"))
        }
    }

    private data class Entry(val kind: String, val quantities: Map<String, String>)

    private fun resourceNames(type: Class<*>): Map<Int, String> =
        type.fields.associate { field -> field.getInt(null) to field.name }

    private fun resources(file: File): Map<String, Entry> {
        assertTrue("missing ${file.absolutePath}", file.isFile)
        val document = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
        val children = document.documentElement.childNodes
        val result = linkedMapOf<String, Entry>()
        for (index in 0 until children.length) {
            val element = children.item(index) as? Element ?: continue
            val name = element.getAttribute("name")
            if (!name.startsWith("nativeroot_copy_")) continue
            when (element.tagName) {
                "string" -> result[name] = Entry("string", mapOf("other" to element.textContent))
                "plurals" -> {
                    val quantities = linkedMapOf<String, String>()
                    val items = element.childNodes
                    for (itemIndex in 0 until items.length) {
                        val item = items.item(itemIndex) as? Element ?: continue
                        quantities[item.getAttribute("quantity")] = item.textContent
                    }
                    result[name] = Entry("plurals", quantities)
                }
            }
        }
        return result
    }

    private fun placeholders(text: String): List<String> =
        PLACEHOLDER.findAll(text).map { it.value }.toList()

    private fun placeholderIndexes(text: String): List<Int> =
        PLACEHOLDER.findAll(text).map { it.groupValues[1].toInt() }.toList()

    private companion object {
        val PLURAL_KEYS = setOf(
            NativeRootCopyKey.VERDICT_DANGER_COUNT,
            NativeRootCopyKey.VERDICT_WARNING_COUNT,
            NativeRootCopyKey.PLURAL_ANCHOR_COUNT,
            NativeRootCopyKey.PLURAL_DRIFT_HIT_COUNT,
            NativeRootCopyKey.PLURAL_HIT_COUNT,
            NativeRootCopyKey.PLURAL_SOURCE_COUNT,
            NativeRootCopyKey.PLURAL_UNATTRIBUTED_EVENT_COUNT,
            NativeRootCopyKey.PLURAL_DIRECT_COUNT,
            NativeRootCopyKey.PLURAL_INDIRECT_COUNT,
        )
        val PLACEHOLDER = Regex("%(\\d+)\\$[sd]")
    }
}
