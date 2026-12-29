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

package com.eltavine.duckdetector.core.copy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class UiTextTest {
    private enum class TestKey : CopyKey {
        Title,
        ItemCount,
    }

    @Test
    fun descriptorsKeepSemanticKeysAndArguments() {
        val title = UiText.Message(TestKey.Title)
        val count = UiText.Plural(
            key = TestKey.ItemCount,
            count = 3,
            args = listOf(
                TextArg.Count(3),
                TextArg.Literal("com.example.app"),
                TextArg.Nested(title),
            ),
        )

        assertEquals(UiText.Message(TestKey.Title, emptyList()), title)
        assertEquals(TestKey.ItemCount, count.key)
        assertEquals(3L, count.count)
        assertEquals(3, count.args.size)
    }

    @Test
    fun literalIsDistinctFromAMessageWithTheSameText() {
        assertNotEquals(UiText.Literal("Title"), UiText.Message(TestKey.Title))
    }

    @Test
    fun copyResolverIsAPureJavaCallback() {
        val resolver = CopyResolver { text -> when (text) {
            is UiText.Literal -> text.value
            is UiText.Message -> "message:${text.key}:${text.args}"
            is UiText.Plural -> "plural:${text.key}:${text.count}:${text.args}"
        } }

        assertEquals(
            "plural:ItemCount:2:[Count(value=2)]",
            resolver.resolve(UiText.Plural(TestKey.ItemCount, 2, listOf(TextArg.Count(2)))),
        )
    }
}
