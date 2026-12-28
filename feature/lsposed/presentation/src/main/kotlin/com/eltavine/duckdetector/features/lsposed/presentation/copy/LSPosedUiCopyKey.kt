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

package com.eltavine.duckdetector.features.lsposed.presentation.copy

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyKey
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedTextArg
import com.eltavine.duckdetector.features.lsposed.domain.copy.resourceName

/**
 * Presentation binding of a feature-owned [LSPosedCopyKey] to `core.copy.CopyKey`.
 *
 * Domain and data stay free of `core:copy`: they produce [LSPosedText] descriptors. This adapter
 * converts every descriptor before the UI resolves it, preserving literals, keys, argument order,
 * plural counts and nested descriptors without inspecting English text.
 */
data class LSPosedUiCopyKey(val key: LSPosedCopyKey) : CopyKey {
    val resourceName: String get() = key.resourceName

    override fun toString(): String = "LSPosedUiCopyKey(${key.name})"
}

fun LSPosedText.toUiText(): UiText = when (this) {
    is LSPosedText.Literal -> UiText.Literal(value)
    is LSPosedText.Message -> UiText.Message(LSPosedUiCopyKey(key), args.map { it.toUiArg() })
    is LSPosedText.Plural -> UiText.Plural(LSPosedUiCopyKey(key), count, args.map { it.toUiArg() })
}

private fun LSPosedTextArg.toUiArg(): TextArg = when (this) {
    is LSPosedTextArg.Literal -> TextArg.Literal(value)
    is LSPosedTextArg.Count -> TextArg.Count(value)
    is LSPosedTextArg.Nested -> TextArg.Nested(text.toUiText())
}

fun lsposedLiteral(value: String): UiText = UiText.Literal(value)

fun lsposedText(key: LSPosedCopyKey, vararg args: UiText): UiText =
    UiText.Message(LSPosedUiCopyKey(key), args.map { TextArg.Nested(it) })

fun lsposedCountedText(key: LSPosedCopyKey, count: Int, vararg args: UiText): UiText =
    UiText.Message(
        LSPosedUiCopyKey(key),
        listOf(TextArg.Count(count.toLong())) + args.map { TextArg.Nested(it) },
    )

fun lsposedPlural(key: LSPosedCopyKey, count: Int, vararg args: UiText): UiText =
    UiText.Plural(
        LSPosedUiCopyKey(key),
        count.toLong(),
        listOf(TextArg.Count(count.toLong())) + args.map { TextArg.Nested(it) },
    )
