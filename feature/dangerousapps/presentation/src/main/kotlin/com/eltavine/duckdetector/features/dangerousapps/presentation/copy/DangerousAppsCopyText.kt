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

package com.eltavine.duckdetector.features.dangerousapps.presentation.copy

import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText

internal fun message(key: DangerousAppsCopyKey, vararg args: TextArg): UiText =
    UiText.Message(key, args.toList())

internal fun plural(key: DangerousAppsCopyKey, count: Int, vararg args: TextArg): UiText =
    UiText.Plural(key, count.toLong(), args.toList())

internal fun count(value: Int): TextArg.Count = TextArg.Count(value.toLong())

internal fun raw(value: String): UiText = UiText.Literal(value)

internal fun rawArg(value: String): TextArg.Literal = TextArg.Literal(value)

internal fun nested(text: UiText): TextArg.Nested = TextArg.Nested(text)

/** Joins already-localized descriptors with the localized comma separator. */
internal fun joinCopy(items: List<UiText>): UiText =
    items.reduce { acc, item -> message(DangerousAppsCopyKey.LIST_JOIN_TWO, nested(acc), nested(item)) }

internal fun joinCopyPlus(items: List<UiText>, extraCount: Int): UiText =
    message(DangerousAppsCopyKey.LIST_PLUS, nested(joinCopy(items)), count(extraCount))
