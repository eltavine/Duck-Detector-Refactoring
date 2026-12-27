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
import androidx.datastore.core.DataMigration
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStoreFile
import com.eltavine.duckdetector.core.designsystem.theme.DuckMiuixStyle
import com.eltavine.duckdetector.core.designsystem.theme.availableDuckStyles
import com.eltavine.duckdetector.core.designsystem.theme.resolveDuckStyle
import com.eltavine.duckdetector.startup.legal.AgreementAcceptanceStore
import io.github.xiaotong6666.uihelper.mode.UiMode
import java.io.IOException
import kotlin.random.Random
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

internal data class UiAppearance(
    val mode: UiMode,
    val miuixStyle: DuckMiuixStyle,
    val fluentCoolMica: Boolean = false,
)

private val UiModeKey = stringPreferencesKey("ui_mode")
private val MiuixStyleKey = stringPreferencesKey("miuix_style")
private val FluentCoolMicaKey = booleanPreferencesKey("fluent_cool_mica")

private fun Preferences.storedMiuixStyle(): DuckMiuixStyle? =
    DuckMiuixStyle.entries.firstOrNull { it.value == this[MiuixStyleKey] }

internal fun Preferences.resolveUiAppearance(sdk: Int = Build.VERSION.SDK_INT): UiAppearance {
    val storedMode = this[UiModeKey]
    val miuixStyle = storedMiuixStyle() ?: when (storedMode) {
        UiMode.Miuix.value -> DuckMiuixStyle.Os3
        else -> DuckMiuixStyle.Os4
    }
    return UiAppearance(
        mode = resolveDuckStyle(storedMode, sdk),
        miuixStyle = miuixStyle,
        fluentCoolMica = this[FluentCoolMicaKey] ?: false,
    )
}

internal fun MutablePreferences.selectUiMode(mode: UiMode) {
    // Keep a legacy user's OS3 choice even if their first action after updating is to switch skins.
    if (storedMiuixStyle() == null) {
        if (this[UiModeKey] == UiMode.Miuix.value) {
            this[MiuixStyleKey] = DuckMiuixStyle.Os3.value
        } else if (mode == UiMode.Miuix) {
            this[MiuixStyleKey] = DuckMiuixStyle.Os4.value
        }
    }
    this[UiModeKey] = mode.value
}

internal fun MutablePreferences.selectMiuixStyle(style: DuckMiuixStyle) {
    if (this[UiModeKey] == UiMode.Miuix.value) this[MiuixStyleKey] = style.value
}

/** Choose once before the first appearance is emitted. Older installs may still use an unsaved default. */
internal class InitialUiModeMigration(
    private val sdk: Int = Build.VERSION.SDK_INT,
    private val random: Random = Random.Default,
    private val agreementAccepted: suspend () -> Boolean?,
) : DataMigration<Preferences> {
    override suspend fun shouldMigrate(currentData: Preferences): Boolean =
        currentData[UiModeKey] == null && agreementAccepted() == false

    override suspend fun migrate(currentData: Preferences): Preferences =
        currentData.toMutablePreferences().apply {
            selectUiMode(availableDuckStyles(sdk).random(random))
        }.toPreferences()

    override suspend fun cleanUp() = Unit
}

/** UI-only preference; detector sessions and the headless SDK never observe the selected skin. */
internal class UiAppearanceStore private constructor(context: Context) {
    private val dataStore = PreferenceDataStoreFactory.create(
        migrations = listOf(
            InitialUiModeMigration { AgreementAcceptanceStore.getInstance(context).prefs.first().accepted },
        ),
        produceFile = { context.preferencesDataStoreFile("duck_ui_appearance") },
    )

    val appearance: Flow<UiAppearance> = dataStore.data
        .catch { error ->
            if (error is IOException) emit(emptyPreferences()) else throw error
        }
        .map { it.resolveUiAppearance() }

    suspend fun setMode(mode: UiMode) {
        dataStore.edit { it.selectUiMode(mode) }
    }

    suspend fun setMiuixStyle(style: DuckMiuixStyle) {
        dataStore.edit { it.selectMiuixStyle(style) }
    }

    suspend fun setFluentCoolMica(enabled: Boolean) {
        dataStore.edit { it[FluentCoolMicaKey] = enabled }
    }

    companion object {
        @Volatile
        private var instance: UiAppearanceStore? = null

        fun getInstance(context: Context): UiAppearanceStore = instance ?: synchronized(this) {
            instance ?: UiAppearanceStore(context.applicationContext).also { instance = it }
        }
    }
}
