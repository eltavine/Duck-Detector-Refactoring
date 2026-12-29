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

package com.eltavine.duckdetector.features.tee.ui.copy

import com.eltavine.duckdetector.core.ui.copy.AndroidCopyCatalog
import com.eltavine.duckdetector.core.ui.copy.CopyEntry
import com.eltavine.duckdetector.features.tee.domain.copy.TeeCopyKey
import com.eltavine.duckdetector.features.tee.presentation.copy.TeeUiCopyKey

/** Binds a producer-owned TEE key enum to feature resources through [TeeUiCopyKey]. */
internal fun <K : TeeCopyKey> producerBind(
    keys: List<K>,
    entry: (K) -> CopyEntry,
): AndroidCopyCatalog =
    AndroidCopyCatalog.from(keys.map(::TeeUiCopyKey)) { uiKey ->
        @Suppress("UNCHECKED_CAST")
        entry(uiKey.key as K)
    }
