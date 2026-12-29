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

package com.eltavine.duckdetector.features.nativeroot.data.native

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootNativeCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NativeRootNativeCopyWireTest {

    @Test
    fun `wire parses code and literal arguments`() {
        val text = parse(msg("prctl_value_errno", lit("13")))

        val message = text as DomainCopyText.Message
        assertEquals(NativeRootNativeCopyId.PRCTL_VALUE_ERRNO, message.key)
        assertEquals(listOf<TextArg>(DomainCopyArg.Literal("13")), message.args)
    }

    @Test
    fun `wire parses messages without arguments and nested messages`() {
        val label = parse(msg("prctl_label")) as DomainCopyText.Message
        assertEquals(NativeRootNativeCopyId.PRCTL_LABEL, label.key)
        assertTrue(label.args.isEmpty())

        val nested = parse(
            msg(
                "prctl_detail_alternative",
                msg("prctl_value_errno", lit("13")),
                lit("v1"),
            ),
        ) as DomainCopyText.Message
        assertEquals(NativeRootNativeCopyId.PRCTL_DETAIL_ALTERNATIVE, nested.key)
        val first = nested.args[0] as DomainCopyArg.Nested
        assertEquals(
            NativeRootNativeCopyId.PRCTL_VALUE_ERRNO,
            (first.text as DomainCopyText.Message).key,
        )
        assertEquals(DomainCopyArg.Literal("v1"), nested.args[1])
    }

    @Test
    fun `literal arguments keep arbitrary UTF-8 evidence byte for byte`() {
        val evidence = "路径 /dev/pts/0\n权限被拒绝 🚫 errno=13"
        for (hex in listOf(hex(evidence), hex(evidence).uppercase())) {
            val message = parse(msg("prctl_detail_version", "L:$hex")) as DomainCopyText.Message
            assertEquals(DomainCopyArg.Literal(evidence), message.args.single())
        }
    }

    @Test
    fun `unknown codes fall back to null at every nesting level`() {
        assertNull(parse(msg("not_a_real_native_code")))
        assertNull(parse(msg("prctl_detail_alternative", msg("not_a_real_native_code"), lit("v1"))))
    }

    @Test
    fun `malformed headers are rejected`() {
        val malformed = listOf(
            "",
            "prctl_label",
            "m:prctl_label:0",
            "M::0",
            "M:prctl_label",
            "M:prctl_label:",
            "M:prctl_label:x",
            "M:prctl_label:-1",
            "M:prctl_label: 0",
        )
        malformed.forEach { wire -> assertNull("wire=$wire", parse(wire)) }
    }

    @Test
    fun `argument count above the protocol limit is rejected`() {
        val tooMany = buildString {
            append("M:prctl_label:257")
            repeat(257) { append(':').append(lit("x")) }
        }
        assertNull(parse(tooMany))
        assertNull(parse("M:prctl_label:257"))
    }

    @Test
    fun `missing or malformed arguments are rejected`() {
        val malformed = listOf(
            "M:prctl_value_errno:1",
            "M:prctl_value_errno:1:L:6",
            "M:prctl_value_errno:1:L:zz",
            "M:prctl_value_errno:1:L:c3",
            "M:prctl_value_errno:1:L:ff",
            "M:prctl_value_errno:1:L41",
            "M:prctl_value_errno:1:X:41",
            "M:prctl_value_errno:1:prctl_label",
            "M:prctl_detail_alternative:2:L:41",
        )
        malformed.forEach { wire -> assertNull("wire=$wire", parse(wire)) }
    }

    @Test
    fun `trailing input after the message is rejected`() {
        val valid = msg("prctl_value_errno", lit("13"))
        assertNull(parse("$valid:extra"))
        assertNull(parse("${valid}x"))
        assertNull(parse("$valid:"))
    }

    @Test
    fun `nesting at the depth limit parses and one level deeper is rejected`() {
        val atLimit = nested(16)
        assertTrue(parse(atLimit) is DomainCopyText.Message)
        assertNull(parse(nested(17)))
    }

    private fun nested(levels: Int): String {
        var wire = msg("prctl_label")
        repeat(levels) { wire = msg("prctl_value_errno", wire) }
        return wire
    }

    private fun parse(wire: String): UiText? = NativeRootNativeCopyWire.parse(wire)

    private fun hex(value: String): String =
        value.toByteArray(Charsets.UTF_8).joinToString("") { "%02x".format(it) }

    private fun lit(value: String): String = "L:" + hex(value)

    private fun msg(code: String, vararg args: String): String = buildString {
        append("M:").append(code).append(':').append(args.size)
        args.forEach { append(':').append(it) }
    }
}
