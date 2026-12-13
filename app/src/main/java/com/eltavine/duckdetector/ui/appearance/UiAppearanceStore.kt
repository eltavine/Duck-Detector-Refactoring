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

package com.eltavine.duckdetector.ui.appearance

import android.content.Context
import android.os.Build
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStoreFile
import com.eltavine.duckdetector.core.designsystem.theme.DuckStyle
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.withContext

/** UI-only preference; detector sessions and the headless SDK never observe the selected skin. */
internal class UiAppearanceStore private constructor(context: Context) {
    private val dataStore = PreferenceDataStoreFactory.create(
        produceFile = { context.preferencesDataStoreFile("duck_ui_appearance") },
    )

    val mode: Flow<DuckStyle> = dataStore.data
        .onStart {
            if (Build.VERSION.SDK_INT !in 36..37) return@onStart
            dataStore.edit { prefs ->
                if (DuckStyle.resolve(prefs[KEY_UI_MODE]) != DuckStyle.Glasmio) return@edit
                val exits = withContext(Dispatchers.IO) { context.recentUiExits() }
                val recover = shouldRecoverGlass(
                    exits = exits,
                    mainProcess = context.applicationInfo.processName,
                    selectedAt = prefs[KEY_SELECTED_AT] ?: 0L,
                    now = System.currentTimeMillis(),
                )
                if (recover) prefs[KEY_UI_MODE] = DuckStyle.Material.value
            }
        }
        .catch { error ->
            if (error is IOException) emit(emptyPreferences()) else throw error
        }
        .map { preferences -> DuckStyle.resolve(preferences[KEY_UI_MODE]) }

    suspend fun setMode(mode: DuckStyle) {
        dataStore.edit {
            it[KEY_UI_MODE] = mode.value
            it[KEY_SELECTED_AT] = System.currentTimeMillis()
        }
    }

    companion object {
        private val KEY_UI_MODE = stringPreferencesKey("ui_mode")
        private val KEY_SELECTED_AT = longPreferencesKey("ui_mode_selected_at")

        @Volatile
        private var instance: UiAppearanceStore? = null

        fun getInstance(context: Context): UiAppearanceStore = instance ?: synchronized(this) {
            instance ?: UiAppearanceStore(context.applicationContext).also { instance = it }
        }
    }
}
