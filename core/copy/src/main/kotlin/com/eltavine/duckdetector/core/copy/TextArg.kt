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
 * One positional argument of a [UiText.Message] or [UiText.Plural].
 *
 * Every argument resolves to a string before the Android resource formats the sentence, so a
 * translated resource uses `%1$s`, `%2$s`, ... for all argument kinds.
 */
public sealed interface TextArg {
    /** A raw value that must be shown exactly as collected. */
    public data class Literal(public val value: String) : TextArg

    /** A number that the resolver formats for the active locale. */
    public data class Count(public val value: Long) : TextArg

    /** Another descriptor resolved before the outer message is formatted. */
    public data class Nested(public val text: UiText) : TextArg
}
