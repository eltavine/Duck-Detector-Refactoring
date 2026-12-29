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

package com.eltavine.duckdetector.features.settings.ui

import androidx.annotation.StringRes
import io.github.xiaotong6666.uihelper.mode.UiMode

/**
 * Resolves the visible name of [mode] through settings resources for every mode, so style
 * choices do not fall back to shared design-system labels outside localization.
 */
@StringRes
internal fun UiMode.settingsStyleLabelRes(): Int = when (this) {
    UiMode.Glasmio -> R.string.settings_style_glasmio
    UiMode.Fluent -> R.string.settings_style_fluent
    UiMode.Material -> R.string.settings_style_material
    UiMode.Miuix -> R.string.settings_style_miuix
}
