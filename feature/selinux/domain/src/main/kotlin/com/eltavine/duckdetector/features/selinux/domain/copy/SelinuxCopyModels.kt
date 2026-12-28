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

package com.eltavine.duckdetector.features.selinux.domain.copy

/**
 * Base type of feature-owned copy keys. Keeping this marker in the domain lets probes describe
 * typed user-visible text without depending on `core:copy` or on the presentation layer.
 */
interface SelinuxCopyKey

/**
 * Feature-owned, pure-JVM text descriptor. It carries structure only (literal, key, plural count,
 * nested argument); localization happens when presentation maps it to `core.copy.UiText`.
 */
sealed interface SelinuxText {
    data class Literal(val value: String) : SelinuxText

    data class Message(
        val key: SelinuxCopyKey,
        val args: List<SelinuxTextArg> = emptyList(),
    ) : SelinuxText

    data class Plural(
        val key: SelinuxCopyKey,
        val count: Long,
        val args: List<SelinuxTextArg> = emptyList(),
    ) : SelinuxText
}

sealed interface SelinuxTextArg {
    data class Literal(val value: String) : SelinuxTextArg

    data class Count(val value: Long) : SelinuxTextArg

    data class Nested(val text: SelinuxText) : SelinuxTextArg
}
