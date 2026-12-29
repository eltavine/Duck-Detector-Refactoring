/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.memory.data.native

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.memory.domain.MemoryNativeCopyId
import com.eltavine.duckdetector.features.memory.domain.TextArg
import com.eltavine.duckdetector.features.memory.domain.UiText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MemoryNativeCopyWireTest {

    @Test
    fun `wire parses code, literal arguments and nested evidence`() {
        val label = parse(msg("legacy_map_cache_app")) as DomainCopyText.Message
        assertEquals(MemoryNativeCopyId.LEGACY_MAP_CACHE_APP, label.key)
        assertTrue(label.args.isEmpty())

        val detail = parse(
            msg(
                "legacy_map_detail_cache_view_differs",
                msg("legacy_map_cache_zygote"),
            ),
        ) as DomainCopyText.Message
        assertEquals(MemoryNativeCopyId.LEGACY_MAP_DETAIL_CACHE_VIEW_DIFFERS, detail.key)
        val nested = detail.args.single() as DomainCopyArg.Nested
        assertEquals(
            MemoryNativeCopyId.LEGACY_MAP_CACHE_ZYGOTE,
            (nested.text as DomainCopyText.Message).key,
        )
    }

    @Test
    fun `literal arguments keep arbitrary UTF-8 evidence byte for byte`() {
        val evidence = "路径 /data/app/基座.apk\n权限被拒绝 🚫 errno=13"
        for (hex in listOf(hex(evidence), hex(evidence).uppercase())) {
            val message = parse(
                msg("legacy_map_detail_exec_inode_differs", "L:$hex"),
            ) as DomainCopyText.Message
            assertEquals(DomainCopyArg.Literal(evidence), message.args.single())
        }
    }

    @Test
    fun `unknown codes and malformed wire return null for literal fallback`() {
        val malformed = listOf(
            "",
            "legacy_map_cache_app",
            "M::0",
            "M:not_a_real_memory_copy_code:0",
            "M:legacy_map_cache_app:-1",
            "M:legacy_map_cache_app:1",
            "M:legacy_map_detail_exec_inode_differs:1:L:zz",
            "M:legacy_map_detail_exec_inode_differs:1:L:c3",
            "M:legacy_map_detail_exec_inode_differs:1:L:ff",
            "M:legacy_map_detail_exec_inode_differs:1:X:41",
            msg("legacy_map_cache_app") + ":extra",
        )
        malformed.forEach { wire -> assertNull("wire=$wire", parse(wire)) }
    }

    @Test
    fun `argument count and nesting limits are enforced`() {
        assertNull(parse("M:legacy_map_cache_app:257"))
        var nested = msg("legacy_map_cache_app")
        repeat(16) { nested = msg("legacy_map_detail_cache_view_differs", nested) }
        assertTrue(parse(nested) is DomainCopyText.Message)
        assertNull(parse(msg("legacy_map_detail_cache_view_differs", nested)))
    }

    private fun parse(wire: String): UiText? = MemoryNativeCopyWire.parse(wire)

    private fun hex(value: String): String =
        value.toByteArray(Charsets.UTF_8).joinToString("") { "%02x".format(it) }

    private fun msg(code: String, vararg args: String): String = buildString {
        append("M:").append(code).append(':').append(args.size)
        args.forEach { append(':').append(it) }
    }
}
