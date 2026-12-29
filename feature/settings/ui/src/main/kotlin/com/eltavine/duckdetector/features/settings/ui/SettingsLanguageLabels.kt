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
import com.eltavine.duckdetector.features.settings.presentation.model.AppLanguage

/** Resolves each language choice to its own settings label instead of relying on UI-helper text. */
@StringRes
internal fun AppLanguage.settingsLanguageLabelRes(): Int = when (this) {
    AppLanguage.SYSTEM -> R.string.settings_language_system
    AppLanguage.ENGLISH -> R.string.settings_language_english
    AppLanguage.SIMPLIFIED_CHINESE -> R.string.settings_language_simplified_chinese
    AppLanguage.TRADITIONAL_CHINESE -> R.string.settings_language_traditional_chinese
    AppLanguage.JAPANESE -> R.string.settings_language_japanese
    AppLanguage.KOREAN -> R.string.settings_language_korean
    AppLanguage.ARABIC -> R.string.settings_language_arabic
    AppLanguage.THAI -> R.string.settings_language_thai
    AppLanguage.VIETNAMESE -> R.string.settings_language_vietnamese
    AppLanguage.UKRAINIAN -> R.string.settings_language_ukrainian
    AppLanguage.PORTUGUESE_BRAZIL -> R.string.settings_language_portuguese_brazil
}
