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

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.Locale

class SoterLocaleProviderTest {

    @Test
    fun `android 13 reads system locale ahead of an app-specific locale`() {
        val provider = SystemAwareSoterLocaleProvider(
            sdkInt = 33,
            systemLocale = { Locale.SIMPLIFIED_CHINESE },
            appLocale = { Locale.US },
        )

        assertEquals(Locale.SIMPLIFIED_CHINESE, provider.current())
    }

    @Test
    fun `android 13 ignores app-specific simplified chinese`() {
        val provider = SystemAwareSoterLocaleProvider(
            sdkInt = 33,
            systemLocale = { Locale.US },
            appLocale = { Locale.SIMPLIFIED_CHINESE },
        )

        assertEquals(Locale.US, provider.current())
    }

    @Test
    fun `older android keeps the app configuration locale`() {
        val provider = SystemAwareSoterLocaleProvider(
            sdkInt = 32,
            systemLocale = { Locale.US },
            appLocale = { Locale.SIMPLIFIED_CHINESE },
        )

        assertEquals(Locale.SIMPLIFIED_CHINESE, provider.current())
    }

    @Test
    fun `missing system locale stays unknown even with a Chinese app locale`() {
        val provider = SystemAwareSoterLocaleProvider(
            sdkInt = 33,
            systemLocale = { null },
            appLocale = { Locale.SIMPLIFIED_CHINESE },
        )

        assertNull(provider.current())
    }

    @Test
    fun `missing legacy configuration does not fall back to the process locale`() {
        val provider = SystemAwareSoterLocaleProvider(
            sdkInt = 32,
            systemLocale = { error("System language API unavailable") },
            appLocale = { null },
        )

        assertNull(provider.current())
    }
}
