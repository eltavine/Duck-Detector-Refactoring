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

package com.eltavine.duckdetector.features.tee.data.soter

import android.app.LocaleManager
import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import java.util.Locale

internal fun interface SoterLocaleProvider {
    fun current(): Locale
}

/**
 * On Android 13+, the app can override its own resources configuration while Soter's Chinese
 * region limitation is defined against the device language. Read the platform's system locales
 * there; older releases have no separate system-language API, so keep their app locale path.
 */
internal class SystemAwareSoterLocaleProvider(
    private val sdkInt: Int = Build.VERSION.SDK_INT,
    private val systemLocale: () -> Locale? = { null },
    private val appLocale: () -> Locale? = { null },
    private val fallbackLocale: () -> Locale = Locale::getDefault,
) : SoterLocaleProvider {
    override fun current(): Locale {
        val preferred = if (sdkInt >= Build.VERSION_CODES.TIRAMISU) {
            systemLocale()
        } else {
            appLocale()
        }
        return preferred ?: fallbackLocale()
    }
}

internal fun soterLocaleProvider(context: Context): SoterLocaleProvider {
    val appContext = context.applicationContext
    return SystemAwareSoterLocaleProvider(
        systemLocale = {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                platformSystemLocale(appContext)
            } else {
                null
            }
        },
        appLocale = { appContext.resources.configuration.locales[0] },
    )
}

@RequiresApi(Build.VERSION_CODES.TIRAMISU)
private fun platformSystemLocale(context: Context): Locale? {
    val localeManager = context.getSystemService(LocaleManager::class.java) ?: return null
    val systemLocales = localeManager.systemLocales
    return if (systemLocales.isEmpty) null else systemLocales[0]
}
