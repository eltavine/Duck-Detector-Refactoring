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

package com.eltavine.duckdetector.features.dangerousapps.data.probes.hma

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.provider.Settings
import android.view.inputmethod.InputMethodManager
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaCallOutcome
import com.eltavine.duckdetector.features.dangerousapps.domain.HmaInputMethodSelection

internal interface HmaInputMethodPlatform {
    fun selected(): HmaInputMethodSelection?
    fun registeredPackages(): Set<String>
    fun packageInfo(packageName: String): HmaCallOutcome
}

internal class AndroidHmaInputMethodPlatform(private val context: Context) : HmaInputMethodPlatform {
    override fun selected(): HmaInputMethodSelection? {
        val setting = Settings.Secure.getString(context.contentResolver, Settings.Secure.DEFAULT_INPUT_METHOD)
        if (setting.isNullOrBlank()) return null
        val component = ComponentName.unflattenFromString(setting)
            ?: error("Default input method component is malformed")
        check(component.packageName.isNotBlank() && component.className.isNotBlank()) {
            "Default input method component is empty"
        }
        return HmaInputMethodSelection(component.flattenToString(), component.packageName)
    }

    override fun registeredPackages(): Set<String> {
        val manager = context.getSystemService(InputMethodManager::class.java)
            ?: error("Input method service is unavailable")
        return manager.inputMethodList.mapTo(linkedSetOf()) { method ->
            check(method.packageName.isNotBlank()) { "Input method registry contains an empty package" }
            method.packageName
        }
    }

    @Suppress("DEPRECATION")
    override fun packageInfo(packageName: String): HmaCallOutcome = try {
        context.packageManager.getPackageInfo(packageName, 0)
        HmaCallOutcome.RETURNED
    } catch (_: PackageManager.NameNotFoundException) {
        HmaCallOutcome.NAME_NOT_FOUND
    }
}
