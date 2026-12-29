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
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainCopyTextTest {
    private enum class TestKey : CopyKey {
        Title,
        Detail,
    }

    private enum class TestExtra {
        Selected,
    }

    private interface SharedKey : CopyKey

    private enum class FirstKey : SharedKey {
        First,
    }

    private enum class SecondKey : SharedKey {
        Second,
    }

    @Test
    fun descriptorsKeepFeatureKeysAndEveryArgumentKind() {
        val title = DomainCopyText.Message(TestKey.Title)
        val detail = DomainCopyText.Message<TestKey>(
            TestKey.Detail,
            DomainCopyArg.Literal("raw evidence"),
            DomainCopyArg.Count(3),
            DomainCopyArg.Nested(title),
            DomainCopyArg.Extra(TestExtra.Selected),
        )

        assertEquals(TestKey.Detail, detail.key)
        assertEquals(4, detail.args.size)
        assertEquals(title, (detail.args[2] as DomainCopyArg.Nested<*>).text)
        assertEquals(TestExtra.Selected, (detail.args[3] as DomainCopyArg.Extra<*>).value)
    }

    @Test
    fun pluralAndJoinArePureValueDescriptors() {
        val items = DomainCopyText.Join<TestKey>(
            listOf(
                DomainCopyText.Message(TestKey.Title),
                DomainCopyText.Literal("raw"),
            ),
            DomainCopySeparator.COMMA,
        )
        val count = DomainCopyText.Plural(
            key = TestKey.Detail,
            count = 2,
            args = listOf(DomainCopyArg.Nested(items)),
        )

        assertEquals(2L, count.count)
        assertEquals(DomainCopySeparator.COMMA, items.separator)
        val arg: DomainCopyArg<TestKey> = count.args.single()
        assertTrue(arg is DomainCopyArg.Nested)
    }

    @Test
    fun literalIsDistinctFromAMessageWithTheSameText() {
        assertNotEquals(DomainCopyText.Literal("Title"), DomainCopyText.Message(TestKey.Title))
    }

    @Test
    fun nestedAndJoinedDescriptorsShareTheParentsKeyFamily() {
        val first = DomainCopyText.Message(FirstKey.First)
        val second = DomainCopyText.Message(SecondKey.Second)
        val joined = DomainCopyText.Join<SharedKey>(
            parts = listOf(first, second),
            separator = DomainCopySeparator.INLINE,
        )
        val parent = DomainCopyText.Message<SharedKey>(
            key = FirstKey.First,
            args = listOf(DomainCopyArg.Nested(joined)),
        )

        assertEquals(FirstKey.First, parent.key)
        val arg: DomainCopyArg<SharedKey> = parent.args.single()
        val text: DomainCopyText<SharedKey> = (arg as DomainCopyArg.Nested).text
        val parts: List<DomainCopyText<SharedKey>> = joined.parts
        assertEquals(joined, text)
        assertEquals(listOf(first, second), parts)
    }
}
