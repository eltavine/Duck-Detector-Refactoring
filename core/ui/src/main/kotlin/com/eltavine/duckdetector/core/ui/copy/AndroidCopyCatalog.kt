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

package com.eltavine.duckdetector.core.ui.copy

import com.eltavine.duckdetector.core.copy.CopyKey

/**
 * An immutable map from a feature's copy keys to its own Android resources.
 *
 * A feature ui module binds its presentation keys once and exposes the result through
 * `DetectorFeature.copyCatalog`. The app composition root merges every feature's catalog and
 * supplies one resolver down the tree, so no feature reads another feature's resources.
 */
public class AndroidCopyCatalog private constructor(
    private val entries: Map<CopyKey, CopyEntry>,
) {
    /** Every bound key; useful for diagnostics and integrity tests. */
    public val keys: Set<CopyKey> get() = entries.keys.toSet()

    public val size: Int get() = entries.size

    public fun isEmpty(): Boolean = entries.isEmpty()

    public operator fun get(key: CopyKey): CopyEntry? = entries[key]

    /**
     * Combines this catalog with [other].
     *
     * @throws IllegalArgumentException if both catalogs bind the same key. A shared message
     * belongs in a shared catalog instead of being bound independently by two features.
     */
    public operator fun plus(other: AndroidCopyCatalog): AndroidCopyCatalog =
        merge(listOf(this, other))

    public companion object {
        public val Empty: AndroidCopyCatalog = AndroidCopyCatalog(emptyMap())

        /**
         * Binds every entry of [keys] through [entry].
         *
         * An exhaustive `when` inside [entry] makes adding an enum constant without a resource
         * binding a compile error. [keys] must not repeat a key.
         */
        public fun <K : CopyKey> from(
            keys: Iterable<K>,
            entry: (K) -> CopyEntry,
        ): AndroidCopyCatalog {
            val bindings = linkedMapOf<CopyKey, CopyEntry>()
            for (key in keys) {
                checkUnbound(key, bindings)
                bindings[key] = entry(key)
            }
            return if (bindings.isEmpty()) Empty else AndroidCopyCatalog(bindings)
        }

        /** Builds a catalog from explicit key-to-resource bindings. */
        public fun of(vararg entries: Pair<CopyKey, CopyEntry>): AndroidCopyCatalog {
            val bindings = linkedMapOf<CopyKey, CopyEntry>()
            for ((key, entry) in entries) {
                checkUnbound(key, bindings)
                bindings[key] = entry
            }
            return if (bindings.isEmpty()) Empty else AndroidCopyCatalog(bindings)
        }

        /**
         * Merges [catalogs] in iteration order.
         *
         * @throws IllegalArgumentException if any key is bound more than once across them.
         */
        public fun merge(catalogs: Iterable<AndroidCopyCatalog>): AndroidCopyCatalog {
            val bindings = linkedMapOf<CopyKey, CopyEntry>()
            for (catalog in catalogs) {
                for ((key, entry) in catalog.entries) {
                    if (key in bindings) {
                        throw IllegalArgumentException(
                            "Copy key $key is bound by more than one catalog",
                        )
                    }
                    bindings[key] = entry
                }
            }
            return if (bindings.isEmpty()) Empty else AndroidCopyCatalog(bindings)
        }

        private fun checkUnbound(
            key: CopyKey,
            bindings: Map<CopyKey, CopyEntry>,
        ) {
            if (key in bindings) {
                throw IllegalArgumentException("Copy key $key is bound more than once")
            }
        }
    }
}
