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

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedCopyId
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedText
import com.eltavine.duckdetector.features.lsposed.domain.copy.LSPosedTextArg
import com.eltavine.duckdetector.features.lsposed.domain.copy.resourceName

/**
 * Presentation binding of a feature-owned [LSPosedCopyId] to `core.copy.CopyKey`.
 *
 * Domain and data stay free of `core:copy`: they produce [LSPosedText] descriptors. This adapter
 * converts every descriptor before the UI resolves it, preserving literals, keys, argument order,
 * plural counts and nested descriptors without inspecting English text.
 */
data class LSPosedUiCopyKey(val key: LSPosedCopyId) : CopyKey {
    val resourceName: String get() = key.resourceName

    override fun toString(): String = "LSPosedUiCopyKey(${key.name})"
}

fun DomainCopyText<*>.toUiText(): UiText = when (this) {
    is DomainCopyText.Literal -> UiText.Literal(value)
    is DomainCopyText.Message -> UiText.Message(
        LSPosedUiCopyKey(key as? LSPosedCopyId ?: error("Non-LSPosed copy key")),
        args.map { it.toUiArg() },
    )
    is DomainCopyText.Plural -> UiText.Plural(
        LSPosedUiCopyKey(key as? LSPosedCopyId ?: error("Non-LSPosed copy key")),
        count,
        args.map { it.toUiArg() },
    )
    is DomainCopyText.Join -> error("LSPosed copy does not produce joined descriptors")
}

private fun DomainCopyArg<*>.toUiArg(): TextArg = when (this) {
    is DomainCopyArg.Literal -> TextArg.Literal(value)
    is DomainCopyArg.Count -> TextArg.Count(value)
    is DomainCopyArg.Nested -> TextArg.Nested(text.toUiText())
    is DomainCopyArg.Extra<*> -> error("Unsupported LSPosed copy argument")
}

fun lsposedLiteral(value: String): UiText = UiText.Literal(value)

fun lsposedText(key: LSPosedCopyId, vararg args: UiText): UiText =
    UiText.Message(LSPosedUiCopyKey(key), args.map { TextArg.Nested(it) })

fun lsposedCountedText(key: LSPosedCopyId, count: Int, vararg args: UiText): UiText =
    UiText.Message(
        LSPosedUiCopyKey(key),
        listOf(TextArg.Count(count.toLong())) + args.map { TextArg.Nested(it) },
    )

fun lsposedPlural(key: LSPosedCopyId, count: Int, vararg args: UiText): UiText =
    UiText.Plural(
        LSPosedUiCopyKey(key),
        count.toLong(),
        listOf(TextArg.Count(count.toLong())) + args.map { TextArg.Nested(it) },
    )
