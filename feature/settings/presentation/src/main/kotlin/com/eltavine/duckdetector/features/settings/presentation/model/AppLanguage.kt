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

package com.eltavine.duckdetector.features.settings.presentation.model

import java.util.Locale

/**
 * App display language options. [SYSTEM] follows the platform locale, including Android 13+
 * per-app language settings; every other entry stores a bundled BCP 47 language tag.
 */
enum class AppLanguage(val tag: String?) {
    SYSTEM(null),
    ENGLISH("en"),
    SIMPLIFIED_CHINESE("zh-CN"),
    TRADITIONAL_CHINESE("zh-TW"),
    JAPANESE("ja"),
    KOREAN("ko"),
    ARABIC("ar"),
    THAI("th"),
    VIETNAMESE("vi"),
    UKRAINIAN("uk"),
    PORTUGUESE_BRAZIL("pt-BR"),
    ;

    companion object {
        /**
         * Normalizes a platform or persisted tag to a bundled locale. Missing, malformed, and
         * unsupported tags follow the system; Chinese script and regional variants select the
         * corresponding bundled translation instead of silently falling back to English.
         */
        fun fromLanguageTag(tag: String?): AppLanguage {
            val normalized = tag?.trim()?.replace('_', '-').orEmpty()
            if (normalized.isEmpty()) return SYSTEM
            val locale = Locale.forLanguageTag(normalized)
            return when (locale.language.lowercase(Locale.ROOT)) {
                "en" -> ENGLISH
                "zh" -> if (
                    locale.script.equals("Hant", ignoreCase = true) ||
                    locale.country in setOf("TW", "HK", "MO")
                ) TRADITIONAL_CHINESE else SIMPLIFIED_CHINESE
                "ja" -> JAPANESE
                "ko" -> KOREAN
                "ar" -> ARABIC
                "th" -> THAI
                "vi" -> VIETNAMESE
                "uk" -> UKRAINIAN
                "pt" -> PORTUGUESE_BRAZIL
                else -> SYSTEM
            }
        }
    }
}
