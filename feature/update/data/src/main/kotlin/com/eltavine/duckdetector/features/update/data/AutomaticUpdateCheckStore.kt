/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.features.update.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.preferencesDataStore
import java.io.IOException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update

private val Context.updateCheckPreferences by preferencesDataStore("automatic_update_checks")
private val enabledKey = booleanPreferencesKey("enabled")

data class AutomaticUpdateCheckPrefs(val choice: Boolean?, val readFailed: Boolean = false) {
    // An absent key follows the existing default. A read failure must not trigger a network check.
    val enabled: Boolean get() = !readFailed && choice != false
}

class AutomaticUpdateCheckStore internal constructor(private val store: DataStore<Preferences>) {
    constructor(context: Context) : this(context.applicationContext.updateCheckPreferences)

    // A failed read completes the inner flow. A successful edit starts a fresh read, even for
    // a same-value write that would not produce a DataStore change notification.
    private val writes = MutableStateFlow(0L)

    @OptIn(ExperimentalCoroutinesApi::class)
    val prefs: Flow<AutomaticUpdateCheckPrefs> = writes.flatMapLatest {
        store.data.map { AutomaticUpdateCheckPrefs(it[enabledKey]) }.catch { error ->
            if (error !is IOException) throw error
            emit(AutomaticUpdateCheckPrefs(choice = null, readFailed = true))
        }
    }.distinctUntilChanged()

    suspend fun setEnabled(enabled: Boolean) {
        store.edit { it[enabledKey] = enabled }
        writes.update { it + 1 }
    }
}
