/*
 * Copyright 2026 Duck Apps Contributor
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * http://www.apache.org/licenses/LICENSE-2.0
 */

package com.eltavine.duckdetector.integrity

import android.content.Context
import com.eltavine.duckdetector.core.native.NativeFailStop
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map

/** Restores the process-local native policy before the app creates detector sessions. */
internal class FailStopPreference private constructor(context: Context) {
    private val preferences = context.getSharedPreferences("native_fail_stop", Context.MODE_PRIVATE)
    private val state = MutableStateFlow(
        if (preferences.contains(KEY_ENABLED)) preferences.getBoolean(KEY_ENABLED, true) else null,
    )

    // An unset preference still enforces fail-stop, but isn't a completed first-run choice.
    val choice: StateFlow<Boolean?> = state
    val enabled = state.map { it ?: true }
    val currentEnabled: Boolean get() = state.value ?: true

    init {
        NativeFailStop.setEnabled(currentEnabled)
    }

    fun setEnabled(enabled: Boolean): Boolean {
        // A disabled policy must survive a process restart before the UI reports it as saved.
        if (!preferences.edit().putBoolean(KEY_ENABLED, enabled).commit()) return false
        NativeFailStop.setEnabled(enabled)
        state.value = enabled
        return true
    }

    companion object {
        private const val KEY_ENABLED = "enabled"

        @Volatile private var instance: FailStopPreference? = null

        fun getInstance(context: Context): FailStopPreference = instance ?: synchronized(this) {
            instance ?: FailStopPreference(context.applicationContext).also { instance = it }
        }
    }
}
