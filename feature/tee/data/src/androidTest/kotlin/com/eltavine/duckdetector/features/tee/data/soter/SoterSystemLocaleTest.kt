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
import android.content.ContextWrapper
import android.content.res.Configuration
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Locale

@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 33)
class SoterSystemLocaleTest {
    @Test
    fun appLanguageOverridesDoNotChangeTheSystemLocale() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val manager = requireNotNull(context.getSystemService(LocaleManager::class.java))
        val systemLocale = requireNotNull(manager.systemLocales[0])
        for (language in listOf(Locale.US, Locale.SIMPLIFIED_CHINESE)) {
            val override = Configuration().apply { setLocale(language) }
            val localized = context.createConfigurationContext(override)
            assertEquals(language, localized.resources.configuration.locales[0])
            // Keep the override on the application context without changing the device settings.
            val app = object : ContextWrapper(context) {
                override fun getApplicationContext(): Context = localized
            }
            assertEquals(systemLocale, soterLocaleProvider(app).current())
        }
    }
}
