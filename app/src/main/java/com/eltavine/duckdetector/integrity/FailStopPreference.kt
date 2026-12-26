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

/** Restores the process-local native policy before the app creates detector sessions. */
internal class FailStopPreference private constructor(context: Context) {
    private val preferences = context.getSharedPreferences("native_fail_stop", Context.MODE_PRIVATE)
    private val state = MutableStateFlow(preferences.getBoolean(KEY_ENABLED, true))

    val enabled: StateFlow<Boolean> = state
    val currentEnabled: Boolean get() = state.value

    init {
        NativeFailStop.setEnabled(state.value)
    }

    fun setEnabled(enabled: Boolean) {
        // A disabled policy must survive a process restart before the UI reports it as saved.
        if (!preferences.edit().putBoolean(KEY_ENABLED, enabled).commit()) return
        NativeFailStop.setEnabled(enabled)
        state.value = enabled
    }

    companion object {
        private const val KEY_ENABLED = "enabled"

        @Volatile private var instance: FailStopPreference? = null

        fun getInstance(context: Context): FailStopPreference = instance ?: synchronized(this) {
            instance ?: FailStopPreference(context.applicationContext).also { instance = it }
        }
    }
}
