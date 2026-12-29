/*
 * Copyright 2026 Duck Apps Contributor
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

package com.eltavine.duckdetector.features.tee.presentation.copy

import com.eltavine.duckdetector.core.copy.DomainCopyText

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.core.copy.CopyKey
import com.eltavine.duckdetector.core.copy.TextArg
import com.eltavine.duckdetector.core.copy.UiText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeePluralCopyKey
import com.eltavine.duckdetector.features.tee.domain.copy.TeeText
import com.eltavine.duckdetector.features.tee.domain.copy.TeeTextArg

/**
 * Presentation binding of a feature-owned [TeeCopyKey] to `core.copy.CopyKey`.
 *
 * The feature domain and data layers stay free of `core:copy` and Android dependencies. Every
 * descriptor crosses the boundary through [toUiText], which preserves literals, keys, argument
 * order, plural counts and nested descriptors without inspecting English text.
 */
data class TeeUiCopyKey(val key: TeeCopyKey) : CopyKey {
    val resourceName: String get() = key.resourceName

    val isPlural: Boolean get() = key is TeePluralCopyKey

    override fun toString(): String = "TeeUiCopyKey(${(key as Enum<*>).name})"
}

/** Converts one pure TEE descriptor into the resolver's [UiText] representation. */
fun DomainCopyText<*>.toUiText(): UiText = when (this) {
    is DomainCopyText.Literal -> UiText.Literal(value)
    is DomainCopyText.Message -> UiText.Message(
        TeeUiCopyKey(key as? TeeCopyKey ?: error("Non-TEE copy key")),
        args.map { it.toUiArg() },
    )
    is DomainCopyText.Plural -> UiText.Plural(
        TeeUiCopyKey(key as? TeeCopyKey ?: error("Non-TEE copy key")),
        count,
        args.map { it.toUiArg() },
    )
    is DomainCopyText.Join -> error("TEE copy does not produce joined descriptors")
}

/** Convenience for presentation-owned messages that have no domain descriptor. */
internal fun teeMessage(key: TeeCopyKey): UiText = UiText.Message(TeeUiCopyKey(key))

private fun DomainCopyArg<*>.toUiArg(): TextArg = when (this) {
    is DomainCopyArg.Literal -> TextArg.Literal(value)
    is DomainCopyArg.Count -> TextArg.Count(value)
    is DomainCopyArg.Nested -> TextArg.Nested(text.toUiText())
    is DomainCopyArg.Extra<*> -> error("Unsupported TEE copy argument")
}
