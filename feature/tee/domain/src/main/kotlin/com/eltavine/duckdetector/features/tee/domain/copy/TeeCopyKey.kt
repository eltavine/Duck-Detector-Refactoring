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

package com.eltavine.duckdetector.features.tee.domain.copy

import com.eltavine.duckdetector.core.copy.DomainCopyArg

import com.eltavine.duckdetector.core.copy.CopyKey

/**
 * Root marker for every localized TEE copy key.
 *
 * Keys live in small enums grouped by UI surface, never in one catch-all enum. Each key owns one
 * Android string resource; [resourceName] is the stable link between the pure-JVM key and the
 * feature/ui resource catalog, so the catalog and its tests can verify 1:1 coverage.
 *
 * This feature-owned contract extends [CopyKey] and has no Android dependency. Presentation
 * wraps each key in `TeeUiCopyKey` when handing descriptors to the UI resolver.
 *
 * New surfaces (leaf diagnostic sections, dialogs, check rows) add a new enum implementing this
 * interface and a matching entry in `TeeCopyCatalog`. A key must never be looked up by an
 * English string or reused for a different meaning; if two producers need different wording,
 * they get two keys.
 */
interface TeeCopyKey : CopyKey {
    val resourceName: String
        get() = "tee_copy_${(this as Enum<*>).name.lowercase()}"
}

/**
 * A key whose resource is a `<plurals>` item. The counted number travels as `DomainCopyArg.Count`.
 */
interface TeePluralCopyKey : TeeCopyKey
