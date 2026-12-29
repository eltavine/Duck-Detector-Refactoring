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

package com.eltavine.duckdetector.features.selinux.presentation.copy

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxCopyKey
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxText
import com.eltavine.duckdetector.features.selinux.domain.copy.SelinuxTextArg

/**
 * Presentation binding of a feature-owned [SelinuxCopyKey] to `core.copy.CopyKey`.
 *
 * The domain and data layers stay free of `core:copy`; every descriptor crosses this boundary
 * through [toUiText], preserving literals, keys, argument order, plural counts and nesting.
 */
data class SelinuxUiCopyKey(val key: SelinuxCopyKey) : CopyKey {
    override fun toString(): String = "SelinuxUiCopyKey(${(key as? Enum<*>)?.name ?: key})"
}

/** Converts one pure SELinux descriptor into the resolver's [UiText] representation. */
fun DomainCopyText<*>.toUiText(): UiText = when (this) {
    is DomainCopyText.Literal -> UiText.Literal(value)
    is DomainCopyText.Message -> UiText.Message(
        SelinuxUiCopyKey(key as? SelinuxCopyKey ?: error("Non-SELinux copy key")),
        args.map { it.toUiArg() },
    )
    is DomainCopyText.Plural -> UiText.Plural(
        SelinuxUiCopyKey(key as? SelinuxCopyKey ?: error("Non-SELinux copy key")),
        count,
        args.map { it.toUiArg() },
    )
    is DomainCopyText.Join -> error("SELinux copy does not produce joined descriptors")
}

private fun DomainCopyArg<*>.toUiArg(): TextArg = when (this) {
    is DomainCopyArg.Literal -> TextArg.Literal(value)
    is DomainCopyArg.Count -> TextArg.Count(value)
    is DomainCopyArg.Nested -> TextArg.Nested(text.toUiText())
    is DomainCopyArg.Extra<*> -> error("Unsupported SELinux copy argument")
}

internal fun selUiMessage(key: SelinuxCopyKey, vararg args: TextArg): UiText =
    UiText.Message(SelinuxUiCopyKey(key), args.toList())

internal fun selUiPlural(key: SelinuxCopyKey, count: Long, vararg args: TextArg): UiText =
    UiText.Plural(SelinuxUiCopyKey(key), count, args.toList())
