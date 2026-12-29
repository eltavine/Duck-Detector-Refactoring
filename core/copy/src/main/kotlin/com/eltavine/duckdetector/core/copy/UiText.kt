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

package com.eltavine.duckdetector.core.copy

/**
 * User-facing text described without choosing a locale or touching Android resources.
 *
 * Presentation and summary code builds these descriptors. The ui layer resolves them while
 * rendering with the active locale, so changing the language re-renders the existing descriptors
 * instead of requiring another scan.
 */
public sealed interface UiText {
    /**
     * Raw content such as a package name, path, property value or hash. It is shown verbatim and
     * is never a lookup key, placeholder or translation target.
     */
    public data class Literal(public val value: String) : UiText

    /**
     * A message bound to [key]. [args] fill the resource's positional placeholders in order.
     * Every argument resolves to a string, so resources use `%1$s`, `%2$s`, ... rather than
     * assembling sentence fragments in Kotlin.
     */
    public data class Message(
        public val key: CopyKey,
        public val args: List<TextArg> = emptyList(),
    ) : UiText

    /**
     * A pluralized message bound to [key]. [count] chooses the plural category. Include a
     * [TextArg.Count] in [args] when the number itself should appear in the sentence.
     */
    public data class Plural(
        public val key: CopyKey,
        public val count: Long,
        public val args: List<TextArg> = emptyList(),
    ) : UiText
}
