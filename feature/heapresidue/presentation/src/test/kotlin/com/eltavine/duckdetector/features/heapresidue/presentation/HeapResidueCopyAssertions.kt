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

package com.eltavine.duckdetector.features.heapresidue.presentation

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.heapresidue.presentation.copy.HeapResidueCopyKey
import com.eltavine.duckdetector.features.heapresidue.presentation.model.HeapResidueDetailRowCopy
import org.junit.Assert.assertEquals

internal fun UiText.assertMessage(key: HeapResidueCopyKey, vararg args: TextArg) {
    val message = this as? UiText.Message ?: throw AssertionError("Expected message $key but was $this")
    assertEquals(key, message.key)
    assertEquals(args.toList(), message.args)
}

internal fun UiText.assertPlural(key: HeapResidueCopyKey, count: Long) {
    val plural = this as? UiText.Plural ?: throw AssertionError("Expected plural $key but was $this")
    assertEquals(key, plural.key)
    assertEquals(count, plural.count)
    assertEquals(listOf(TextArg.Count(count)), plural.args)
}

internal fun UiText.assertLiteral(expected: String) {
    val literal = this as? UiText.Literal ?: throw AssertionError("Expected literal '$expected' but was $this")
    assertEquals(expected, literal.value)
}

internal fun List<HeapResidueDetailRowCopy>.rowFor(label: HeapResidueCopyKey): HeapResidueDetailRowCopy =
    single { row -> (row.label as? UiText.Message)?.key == label }
