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

package com.eltavine.duckdetector.core.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidCopyResolverTest {
    private enum class TestKey : CopyKey {
        Title,
        ItemSummary,
        SignalCount,
    }

    private enum class OtherKey : CopyKey {
        Shared,
    }

    private val catalog = AndroidCopyCatalog.from(TestKey.entries) { key ->
        when (key) {
            TestKey.Title -> CopyEntry.Text(resourceId = TEXT_TITLE)
            TestKey.ItemSummary -> CopyEntry.Text(resourceId = TEXT_ITEM_SUMMARY)
            TestKey.SignalCount -> CopyEntry.Plural(resourceId = PLURAL_SIGNAL_COUNT)
        }
    }

    @Test
    fun literalIsReturnedVerbatimWithoutLookingUpAResource() {
        val access = RecordingAccess()
        val resolver = AndroidCopyResolver(access, AndroidCopyCatalog.Empty)

        val result = resolver.resolve(UiText.Literal("100% raw %s value"))

        assertEquals("100% raw %s value", result)
        assertTrue(access.calls.isEmpty())
    }

    @Test
    fun messagePassesArgumentsInOrderAfterResolvingCountsAndNestedText() {
        val access = RecordingAccess()
        val resolver = AndroidCopyResolver(access, catalog)

        val result = resolver.resolve(
            UiText.Message(
                key = TestKey.ItemSummary,
                args = listOf(
                    TextArg.Literal("com.example.app"),
                    TextArg.Count(12_345),
                    TextArg.Nested(
                        UiText.Message(
                            key = TestKey.Title,
                            args = listOf(TextArg.Literal("value")),
                        ),
                    ),
                ),
            ),
        )

        assertEquals("text[3002] com.example.app|12,345|text[3001] value", result)
        assertEquals(
            listOf(
                "text:3001:value",
                "text:3002:com.example.app|12,345|text[3001] value",
            ),
            access.calls,
        )
    }

    @Test
    fun messageWithoutArgumentsUsesTheUnformattedResourceOverload() {
        val access = RecordingAccess()
        val resolver = AndroidCopyResolver(access, catalog)

        assertEquals("text[3001]", resolver.resolve(UiText.Message(TestKey.Title)))
        assertEquals(listOf("text:3001:<none>"), access.calls)
    }

    @Test
    fun pluralSelectsWithCountAndPassesFormattedArguments() {
        val access = RecordingAccess()
        val resolver = AndroidCopyResolver(access, catalog)

        val result = resolver.resolve(
            UiText.Plural(
                key = TestKey.SignalCount,
                count = 2,
                args = listOf(TextArg.Count(2), TextArg.Literal("signals")),
            ),
        )

        assertEquals("plural[4001] q=2 2|signals", result)
        assertEquals(listOf("plural:4001:2:2|signals"), access.calls)
    }

    @Test
    fun pluralCountIsClampedOnlyForSelectionAndArgumentsKeepTheirRealValue() {
        val access = RecordingAccess()
        val resolver = AndroidCopyResolver(access, catalog)

        val large = resolver.resolve(
            UiText.Plural(TestKey.SignalCount, Long.MAX_VALUE, listOf(TextArg.Count(Long.MAX_VALUE))),
        )
        val negative = resolver.resolve(UiText.Plural(TestKey.SignalCount, -3))

        assertEquals("plural[4001] q=${Int.MAX_VALUE} 9,223,372,036,854,775,807", large)
        assertEquals("plural[4001] q=-3 <none>", negative)
    }

    @Test
    fun messageBoundToPluralEntryFailsWithTheKeyInTheMessage() {
        val resolver = AndroidCopyResolver(RecordingAccess(), catalog)
        val error = assertThrows(IllegalStateException::class.java) {
            resolver.resolve(UiText.Message(TestKey.SignalCount))
        }
        assertTrue(error.message!!.contains("SignalCount"))
        assertTrue(error.message!!.contains("plural entry"))
    }

    @Test
    fun pluralBoundToTextEntryFailsWithTheKeyInTheMessage() {
        val resolver = AndroidCopyResolver(RecordingAccess(), catalog)
        val error = assertThrows(IllegalStateException::class.java) {
            resolver.resolve(UiText.Plural(TestKey.Title, 1))
        }
        assertTrue(error.message!!.contains("Title"))
        assertTrue(error.message!!.contains("text entry"))
    }

    @Test
    fun unboundKeyFailsInsteadOfShowingTheKey() {
        val resolver = AndroidCopyResolver(RecordingAccess(), AndroidCopyCatalog.Empty)
        val error = assertThrows(IllegalStateException::class.java) {
            resolver.resolve(UiText.Message(TestKey.Title))
        }
        assertTrue(error.message!!.contains("No copy entry is bound"))
        assertTrue(error.message!!.contains("Title"))
    }

    @Test
    fun catalogRetainsEveryBindingAndSupportsLookup() {
        assertEquals(TestKey.entries.toSet(), catalog.keys)
        assertEquals(3, catalog.size)
        assertEquals(CopyEntry.Text(TEXT_TITLE), catalog[TestKey.Title])
        assertEquals(CopyEntry.Plural(PLURAL_SIGNAL_COUNT), catalog[TestKey.SignalCount])
        assertEquals(null, catalog[OtherKey.Shared])
    }

    @Test
    fun catalogRejectsDuplicateKeysAndCrossCatalogCollisions() {
        val duplicate = assertThrows(IllegalArgumentException::class.java) {
            AndroidCopyCatalog.of(
                TestKey.Title to CopyEntry.Text(TEXT_TITLE),
                TestKey.Title to CopyEntry.Text(TEXT_ITEM_SUMMARY),
            )
        }
        assertTrue(duplicate.message!!.contains("Title"))

        val repeatedFrom = assertThrows(IllegalArgumentException::class.java) {
            AndroidCopyCatalog.from(listOf(TestKey.Title, TestKey.Title)) {
                CopyEntry.Text(TEXT_TITLE)
            }
        }
        assertTrue(repeatedFrom.message!!.contains("Title"))

        val collision = assertThrows(IllegalArgumentException::class.java) {
            catalog + AndroidCopyCatalog.of(TestKey.Title to CopyEntry.Text(TEXT_TITLE))
        }
        assertTrue(collision.message!!.contains("Title"))
        assertTrue(collision.message!!.contains("more than one catalog"))
    }

    @Test
    fun mergeCombinesDisjointCatalogsAndIsEmptyWhenThereAreNone() {
        val other = AndroidCopyCatalog.of(OtherKey.Shared to CopyEntry.Text(TEXT_TITLE))
        val merged = AndroidCopyCatalog.merge(listOf(AndroidCopyCatalog.Empty, catalog, other))

        assertEquals(4, merged.size)
        assertSame(other[OtherKey.Shared], merged[OtherKey.Shared])
        assertEquals(CopyEntry.Text(TEXT_TITLE), merged[TestKey.Title])
        assertSame(AndroidCopyCatalog.Empty, AndroidCopyCatalog.Empty)
        assertSame(AndroidCopyCatalog.Empty, AndroidCopyCatalog.merge(emptyList()))
        assertSame(AndroidCopyCatalog.Empty, AndroidCopyCatalog.of())
        assertSame(AndroidCopyCatalog.Empty, AndroidCopyCatalog.from(emptyList<TestKey>()) { CopyEntry.Text(TEXT_TITLE) })
    }

    private companion object {
        const val TEXT_TITLE = 3001
        const val TEXT_ITEM_SUMMARY = 3002
        const val PLURAL_SIGNAL_COUNT = 4001
    }

    private class RecordingAccess : CopyResourceAccess {
        val calls = mutableListOf<String>()

        override fun text(resourceId: Int, args: Array<Any>): String {
            val suffix = if (args.isEmpty()) "<none>" else args.joinToString("|")
            calls += "text:$resourceId:$suffix"
            return if (args.isEmpty()) "text[$resourceId]" else "text[$resourceId] $suffix"
        }

        override fun plural(resourceId: Int, quantity: Int, args: Array<Any>): String {
            val suffix = if (args.isEmpty()) "<none>" else args.joinToString("|")
            calls += "plural:$resourceId:$quantity:$suffix"
            return "plural[$resourceId] q=$quantity $suffix"
        }

        override fun formatCount(value: Long): String =
            String.format(java.util.Locale.US, "%,d", value)
    }
}
