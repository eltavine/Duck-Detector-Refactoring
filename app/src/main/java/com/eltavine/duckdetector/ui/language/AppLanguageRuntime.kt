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

package com.eltavine.duckdetector.ui.language

import android.app.Activity
import android.app.LocaleManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList
import androidx.annotation.RequiresApi
import com.eltavine.duckdetector.features.settings.presentation.model.AppLanguage
import java.util.Locale

private const val LANGUAGE_PREFERENCES = "duck_language"
private const val LANGUAGE_TAG = "language"

/**
 * Android 13+ owns the selected tag in [LocaleManager], so changes made in system settings stay
 * authoritative. Older releases persist the same choice locally and apply it when an activity's
 * base context is created.
 */
internal fun resolveAppLanguage(
    sdkInt: Int,
    platformLanguageTags: List<String>,
    storedTag: String?,
): AppLanguage {
    val selectedTag = if (sdkInt >= 33) platformLanguageTags.firstOrNull() else storedTag
    return AppLanguage.fromLanguageTag(selectedTag)
}

internal data class LegacyLanguageHandoff(
    val platformLanguageTag: String? = null,
    val clearLegacyPreference: Boolean = false,
)

/**
 * Android 13 moves ownership of the app language to [LocaleManager], whose empty selection means
 * "follow system". Hand off a valid pre-33 preference once so an OS upgrade preserves it, and
 * retire it only when a platform choice already owns the decision.
 */
internal fun planLegacyLanguageHandoff(
    sdkInt: Int,
    platformLanguageTags: List<String>,
    storedTag: String?,
): LegacyLanguageHandoff {
    if (sdkInt < 33) return LegacyLanguageHandoff()
    if (platformLanguageTags.isNotEmpty()) {
        return LegacyLanguageHandoff(clearLegacyPreference = storedTag != null)
    }
    val legacyTag = AppLanguage.fromLanguageTag(storedTag).tag
        ?: return LegacyLanguageHandoff()
    return LegacyLanguageHandoff(
        platformLanguageTag = legacyTag,
        clearLegacyPreference = true,
    )
}

internal object AppLanguageRuntime {
    fun current(activity: Activity): AppLanguage {
        val sdkInt = Build.VERSION.SDK_INT
        val platformTags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            platformLanguageTags(activity)
        } else {
            emptyList()
        }
        val storedTag = if (sdkInt < 33) {
            languagePreferences(activity).getString(LANGUAGE_TAG, null)
        } else {
            null
        }
        return resolveAppLanguage(sdkInt, platformTags, storedTag)
    }

    fun select(activity: Activity, language: AppLanguage) {
        if (Build.VERSION.SDK_INT >= 33) {
            applyPlatformLanguage(activity, language)
            return
        }
        val editor = languagePreferences(activity).edit()
        if (language.tag == null) {
            editor.remove(LANGUAGE_TAG)
        } else {
            editor.putString(LANGUAGE_TAG, language.tag)
        }
        editor.apply()
        activity.recreate()
    }

    fun wrap(context: Context): Context {
        if (Build.VERSION.SDK_INT >= 33) {
            handOffLegacyLanguage(context)
            return context
        }
        val storedTag = languagePreferences(context).getString(LANGUAGE_TAG, null)
        val selected = AppLanguage.fromLanguageTag(storedTag)
        val locale = selected.tag?.let(Locale::forLanguageTag)
            ?: context.resources.configuration.locales[0]
        Locale.setDefault(locale)
        if (selected.tag == null) return context
        val configuration = Configuration(context.resources.configuration).apply {
            setLocale(locale)
        }
        return context.createConfigurationContext(configuration)
    }

    @RequiresApi(33)
    private fun platformLanguageTags(context: Context): List<String> {
        val manager = context.getSystemService(LocaleManager::class.java) ?: return emptyList()
        val locales = manager.applicationLocales
        return List(locales.size()) { index -> locales[index].toLanguageTag() }
    }

    @RequiresApi(33)
    private fun handOffLegacyLanguage(context: Context) {
        val manager = context.getSystemService(LocaleManager::class.java) ?: return
        val preferences = languagePreferences(context)
        val handoff = planLegacyLanguageHandoff(
            Build.VERSION.SDK_INT,
            platformLanguageTags(context),
            preferences.getString(LANGUAGE_TAG, null),
        )
        handoff.platformLanguageTag?.let { tag ->
            manager.applicationLocales = LocaleList.forLanguageTags(tag)
        }
        if (handoff.clearLegacyPreference) {
            preferences.edit().remove(LANGUAGE_TAG).apply()
        }
    }

    @RequiresApi(33)
    private fun applyPlatformLanguage(activity: Activity, language: AppLanguage) {
        val manager = activity.getSystemService(LocaleManager::class.java) ?: return
        val locales = language.tag?.let { LocaleList.forLanguageTags(it) }
            ?: LocaleList.getEmptyLocaleList()
        manager.applicationLocales = locales
    }

    private fun languagePreferences(context: Context) = context.getSharedPreferences(
        LANGUAGE_PREFERENCES,
        Context.MODE_PRIVATE,
    )
}
