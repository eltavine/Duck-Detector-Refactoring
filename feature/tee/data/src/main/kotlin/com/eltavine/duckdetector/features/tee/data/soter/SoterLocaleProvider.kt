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
    fun current(): Locale?
}

/**
 * Android 13+ can put a per-app language first in the resource configuration. Earlier Android
 * versions apply DuckDetector's override only to the activity. If the source is unavailable,
 * leave the condition unknown since Locale.getDefault() can also follow the UI language.
 */
internal class SystemAwareSoterLocaleProvider(
    private val sdkInt: Int = Build.VERSION.SDK_INT,
    private val systemLocale: () -> Locale?,
    private val appLocale: () -> Locale?,
) : SoterLocaleProvider {
    override fun current(): Locale? = if (sdkInt >= Build.VERSION_CODES.TIRAMISU) {
        systemLocale()
    } else {
        appLocale()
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
    return try {
        context.getSystemService(LocaleManager::class.java)?.systemLocales?.get(0)
    } catch (_: RuntimeException) {
        // A failed system service call should leave the other Soter observations available.
        null
    }
}
