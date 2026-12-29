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

package com.eltavine.duckdetector.features.lsposed.domain.copy

import com.eltavine.duckdetector.core.copy.DomainCopyArg
import com.eltavine.duckdetector.core.copy.DomainCopyText

/**
 * Pure-JVM builders for feature-owned descriptors. Producers describe semantics here; only the
 * UI module knows Android resource ids and only the composition root resolves the active locale.
 */
typealias LSPosedText = DomainCopyText<LSPosedCopyId>

typealias LSPosedTextArg = DomainCopyArg<LSPosedCopyId>

fun lsposedLiteral(value: String): LSPosedText = DomainCopyText.Literal(value)

fun lsposedText(
    key: LSPosedCopyId,
    vararg args: LSPosedText,
): LSPosedText = DomainCopyText.Message(key, lsposedNested(args))

/** A message whose first positional argument is the locale-formatted [count]. */
fun lsposedCountedText(
    key: LSPosedCopyId,
    count: Int,
    vararg args: LSPosedText,
): LSPosedText = DomainCopyText.Message(
    key,
    listOf(DomainCopyArg.Count(count.toLong())) + lsposedNested(args),
)

/** A plural whose first positional argument is the locale-formatted [count]. */
fun lsposedPlural(
    key: LSPosedCopyId,
    count: Int,
    vararg args: LSPosedText,
): LSPosedText = DomainCopyText.Plural(
    key,
    count.toLong(),
    listOf(DomainCopyArg.Count(count.toLong())) + lsposedNested(args),
)

private fun lsposedNested(args: Array<out LSPosedText>): List<LSPosedTextArg> =
    args.map { DomainCopyArg.Nested(it) }

data class LSPosedSignalCopy(
    val label: LSPosedText,
    val value: LSPosedText,
    val detail: LSPosedText? = null,
)

data class LSPosedMethodCopy(
    val label: LSPosedText,
    val summary: LSPosedText,
    val detail: LSPosedText? = null,
)
