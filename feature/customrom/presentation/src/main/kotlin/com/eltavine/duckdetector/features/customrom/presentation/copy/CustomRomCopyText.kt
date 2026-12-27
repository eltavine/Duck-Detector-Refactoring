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

package com.eltavine.duckdetector.features.customrom.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText

/** Builds a fixed-copy descriptor bound to [key]. */
internal fun message(key: CustomRomCopyKey, vararg args: TextArg): UiText =
    UiText.Message(key = key, args = args.toList())

/** Builds a counted descriptor; plural wording is selected by the resource, the count fills %1$s. */
internal fun plural(key: CustomRomCopyKey, count: Int): UiText =
    UiText.Plural(key = key, count = count.toLong(), args = listOf(TextArg.Count(count.toLong())))

/** Wraps raw evidence, paths, identifiers, or producer error text without interpretation. */
internal fun literal(value: String): UiText = UiText.Literal(value)

/** A formatted count argument. */
internal fun count(value: Int): TextArg = TextArg.Count(value.toLong())

/** A nested copy descriptor used as an argument to another message. */
internal fun nested(text: UiText): TextArg = TextArg.Nested(text)

/** A literal text argument (raw evidence or a raw ROM name). */
internal fun raw(value: String): TextArg = TextArg.Literal(value)
