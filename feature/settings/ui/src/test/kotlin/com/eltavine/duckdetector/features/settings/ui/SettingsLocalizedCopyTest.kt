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

package com.eltavine.duckdetector.features.settings.ui

import com.eltavine.duckdetector.core.designsystem.theme.availableDuckStyles
import com.eltavine.duckdetector.features.settings.ui.components.authorContributionForKey
import io.github.xiaotong6666.uihelper.mode.UiMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SettingsLocalizedCopyTest {
    @Test
    fun styleLabelResourcesCoverEveryUiMode() {
        val expected = mapOf(
            UiMode.Glasmio to R.string.settings_style_glasmio,
            UiMode.Fluent to R.string.settings_style_fluent,
            UiMode.Material to R.string.settings_style_material,
            UiMode.Miuix to R.string.settings_style_miuix,
        )

        assertEquals(expected, UiMode.entries.associateWith { it.settingsStyleLabelRes() })
        assertEquals(UiMode.entries.toSet(), availableDuckStyles(sdk = 35).toSet())
    }

    @Test
    fun authorContributionKeysResolveToDedicatedLabelResources() {
        val expected = mapOf(
            "ui" to R.string.author_contribution_ui,
            "cpp" to R.string.author_contribution_cpp,
            "asm" to R.string.author_contribution_asm,
            "kotlin" to R.string.author_contribution_kotlin,
            "security" to R.string.author_contribution_security,
        )

        expected.forEach { (key, labelRes) ->
            assertEquals(labelRes, authorContributionForKey(key)?.labelRes)
        }
        assertNull(authorContributionForKey("unmapped"))
    }
}
