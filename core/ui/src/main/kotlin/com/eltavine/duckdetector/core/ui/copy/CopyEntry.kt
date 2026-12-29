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

import androidx.annotation.PluralsRes
import androidx.annotation.StringRes

/**
 * The Android resource that provides one [com.eltavine.duckdetector.core.copy.CopyKey].
 *
 * The feature's ui module owns these bindings and the resource files they point at. Keeping the
 * resource id typed avoids reflective resource lookup and lets Android supply the default-English
 * fallback and per-language resource selection.
 */
public sealed interface CopyEntry {
    /** A `string` resource rendered for a `UiText.Message`. */
    public data class Text(@StringRes public val resourceId: Int) : CopyEntry

    /** A `plurals` resource rendered for a `UiText.Plural`. */
    public data class Plural(@PluralsRes public val resourceId: Int) : CopyEntry
}
