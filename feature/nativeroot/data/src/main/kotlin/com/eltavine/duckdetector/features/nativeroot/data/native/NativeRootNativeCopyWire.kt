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

package com.eltavine.duckdetector.features.nativeroot.data.native

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText
import com.eltavine.duckdetector.features.nativeroot.domain.NativeRootNativeCopyId
import com.eltavine.duckdetector.features.nativeroot.domain.TextArg
import com.eltavine.duckdetector.features.nativeroot.domain.UiText
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * Decodes the native copy wire: `M:<code>:<argc>` followed by `:L:<hex>` literal arguments or
 * `:` plus a nested message. Literal bytes arrive as lowercase UTF-8 hex so arbitrary evidence
 * never needs escaping. Unknown codes, malformed tokens, and truncated messages return null;
 * callers keep the raw canonical text as the fallback for that field.
 */
internal object NativeRootNativeCopyWire {
    private const val MESSAGE_PREFIX = "M:"
    private const val LITERAL_PREFIX = "L:"
    private const val MAX_DEPTH = 16
    private const val MAX_ARGS = 256

    fun parse(wire: String): UiText? {
        if (wire.isEmpty()) return null
        val reader = Reader(wire)
        val text = reader.readText(depth = 0) ?: return null
        return text.takeIf { reader.atEnd() }
    }

    private class Reader(private val wire: String) {
        private var index = 0

        fun atEnd(): Boolean = index == wire.length

        fun readText(depth: Int): UiText? {
            if (depth > MAX_DEPTH || !consume(MESSAGE_PREFIX)) return null
            val code = readUntil(':')
            if (!consume(":")) return null
            val count = readDigits().toIntOrNull() ?: return null
            if (count > MAX_ARGS) return null
            val args = ArrayList<TextArg>(count)
            repeat(count) {
                if (!consume(":")) return null
                if (consume(LITERAL_PREFIX)) {
                    args += DomainCopyArg.Literal(decodeUtf8Hex(readUntil(':')) ?: return null)
                } else {
                    args += DomainCopyArg.Nested(readText(depth + 1) ?: return null)
                }
            }
            val id = NativeRootNativeCopyId.fromCode(code) ?: return null
            return DomainCopyText.Message(id, args)
        }

        private fun peek(prefix: String): Boolean = wire.startsWith(prefix, startIndex = index)

        private fun consume(prefix: String): Boolean {
            if (!peek(prefix)) return false
            index += prefix.length
            return true
        }

        private fun readDigits(): String {
            val start = index
            while (index < wire.length && wire[index] in '0'..'9') index++
            return wire.substring(start, index)
        }

        private fun readUntil(delimiter: Char): String {
            val start = index
            while (index < wire.length && wire[index] != delimiter) index++
            return wire.substring(start, index)
        }
    }

    private fun hexDigit(char: Char): Int = when (char) {
        in '0'..'9' -> char - '0'
        in 'a'..'f' -> char - 'a' + 10
        in 'A'..'F' -> char - 'A' + 10
        else -> -1
    }

    private fun decodeUtf8Hex(hex: String): String? {
        if (hex.length % 2 != 0) return null
        val bytes = ByteArray(hex.length / 2)
        for (offset in bytes.indices) {
            val high = hexDigit(hex[offset * 2])
            val low = hexDigit(hex[offset * 2 + 1])
            if (high < 0 || low < 0) return null
            bytes[offset] = ((high shl 4) or low).toByte()
        }
        return try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }
}
