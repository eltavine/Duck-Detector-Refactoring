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

package com.eltavine.duckdetector.startup.legal

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.preferencesDataStoreFile
import java.io.IOException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.map

data class AgreementAcceptancePrefs(
    /** A failed read cannot establish either consent or a fresh install. */
    val accepted: Boolean?,
)

class AgreementAcceptanceStore internal constructor(
    private val dataStore: DataStore<Preferences>,
) {
    private val acceptedAfterReadFailure = MutableStateFlow(AgreementAcceptancePrefs(accepted = null))

    val prefs: Flow<AgreementAcceptancePrefs> = dataStore.data
        .map { AgreementAcceptancePrefs(accepted = it[KEY_ACCEPTED] ?: false) }
        .catch { error ->
            if (error !is IOException) throw error
            emitAll(acceptedAfterReadFailure)
        }

    suspend fun accept() {
        dataStore.edit { prefs ->
            prefs[KEY_ACCEPTED] = true
        }
        acceptedAfterReadFailure.value = AgreementAcceptancePrefs(accepted = true)
    }

    companion object {
        @Volatile
        private var instance: AgreementAcceptanceStore? = null

        private val KEY_ACCEPTED = booleanPreferencesKey("accepted")

        fun getInstance(context: Context): AgreementAcceptanceStore {
            return instance ?: synchronized(this) {
                instance ?: create(context.applicationContext).also { instance = it }
            }
        }

        private fun create(context: Context) = AgreementAcceptanceStore(
            PreferenceDataStoreFactory.create {
                context.preferencesDataStoreFile("startup_agreement_prefs")
            },
        )
    }
}
