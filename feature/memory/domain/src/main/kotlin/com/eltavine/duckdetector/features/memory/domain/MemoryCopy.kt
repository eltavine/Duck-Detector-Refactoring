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

package com.eltavine.duckdetector.features.memory.domain

/** Domain identifiers accepted by typed feature copy: runtime copy plus native probe copy. */
sealed interface MemoryTextKey

/** Feature-internal text descriptors used by data producers; presentation binds them to CopyKey. */
sealed interface UiText {
    data class Literal(val value: String) : UiText
    class Message(val key: MemoryTextKey, val args: List<TextArg>) : UiText {
        constructor(key: MemoryTextKey, vararg args: TextArg) : this(key, args.toList())
    }
    class Plural(val key: MemoryTextKey, val count: Long, val args: List<TextArg>) : UiText {
        constructor(key: MemoryTextKey, count: Long, vararg args: TextArg) : this(key, count, args.toList())
    }
}

sealed interface TextArg {
    data class Literal(val value: String) : TextArg
    data class Count(val value: Long) : TextArg
    data class Nested(val text: UiText) : TextArg
}

data class MemoryFindingCopy(val label: UiText, val detail: UiText? = null)
data class MemoryMethodCopy(val label: UiText? = null, val summary: UiText, val detail: UiText)
