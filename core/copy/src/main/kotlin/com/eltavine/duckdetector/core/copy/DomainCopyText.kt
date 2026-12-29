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
 * Pure-JVM copy descriptor owned by a feature's domain or data layer.
 *
 * Unlike [UiText], whose [CopyKey] is bound to presentation resources, [K] is a feature-owned
 * semantic identifier. Domains and data producers can therefore describe user-visible text
 * without depending on Android, resource names or presentation keys. Nested arguments and joined
 * parts carry the same [K] as their enclosing message so a feature cannot mix unrelated key
 * families before presentation. A [DomainCopyArg.Extra] may carry a typed domain value that
 * presentation knows how to render semantically.
 *
 * Presentation maps each feature descriptor to [UiText] and remains the only layer that chooses
 * a locale and an Android resource. These types are plain values: they hold no context, resource
 * identifier or mutable state.
 */
public sealed interface DomainCopyText<out K : CopyKey> {
    /** Raw content that must be shown exactly as collected. */
    public data class Literal(public val value: String) : DomainCopyText<Nothing>

    /** A message bound to a feature-owned semantic [key]. */
    public data class Message<K : CopyKey>(
        public val key: K,
        public val args: List<DomainCopyArg<K>> = emptyList(),
    ) : DomainCopyText<K> {
        public constructor(key: K, vararg args: DomainCopyArg<K>) : this(key, args.toList())
    }

    /** A pluralized message bound to a feature-owned semantic [key]. */
    public data class Plural<K : CopyKey>(
        public val key: K,
        public val count: Long,
        public val args: List<DomainCopyArg<K>> = emptyList(),
    ) : DomainCopyText<K> {
        public constructor(
            key: K,
            count: Long,
            vararg args: DomainCopyArg<K>,
        ) : this(key, count, args.toList())
    }

    /** A sequence of descriptors joined by a locale-specific separator. */
    public data class Join<K : CopyKey>(
        public val parts: List<DomainCopyText<K>>,
        public val separator: DomainCopySeparator = DomainCopySeparator.LINE,
    ) : DomainCopyText<K>
}

/** One positional argument of a [DomainCopyText.Message] or [DomainCopyText.Plural]. */
public sealed interface DomainCopyArg<out K : CopyKey> {
    /** Raw evidence or a technical identifier shown verbatim. */
    public data class Literal(public val value: String) : DomainCopyArg<Nothing>

    /** A numeric value formatted as text in the active locale. */
    public data class Count(public val value: Long) : DomainCopyArg<Nothing>

    /**
     * A nested domain descriptor resolved before the outer message is formatted.
     *
     * The nested text must use the same feature key type as its enclosing message. Cross-feature
     * composition belongs in presentation [UiText] instead.
     */
    public data class Nested<K : CopyKey>(
        public val text: DomainCopyText<K>,
    ) : DomainCopyArg<K>

    /** A feature-owned semantic value rendered by the feature's presentation mapper. */
    public data class Extra<E>(public val value: E) : DomainCopyArg<Nothing>
}

/** Separator semantics for [DomainCopyText.Join]; presentation binds each value to its own copy. */
public enum class DomainCopySeparator {
    INLINE,
    LINE,
    BLOCK,
    COMMA,
}
