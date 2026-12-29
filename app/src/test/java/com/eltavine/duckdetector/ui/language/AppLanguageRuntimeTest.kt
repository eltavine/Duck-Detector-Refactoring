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

package com.eltavine.duckdetector.ui.language

import com.eltavine.duckdetector.features.settings.presentation.model.AppLanguage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLanguageRuntimeTest {
    @Test
    fun everySelectableLanguageStoresATagThatMapsBackToItself() {
        val tags = AppLanguage.entries.mapNotNull { it.tag }

        assertEquals(AppLanguage.entries.size - 1, tags.size)
        assertEquals(tags.size, tags.toSet().size)
        AppLanguage.entries.forEach { language ->
            if (language == AppLanguage.SYSTEM) {
                assertNull(language.tag)
            } else {
                assertEquals(language, AppLanguage.fromLanguageTag(language.tag))
            }
        }
    }

    @Test
    fun regionalAndScriptVariantsChooseABundledTranslation() {
        val cases = mapOf(
            "en-US" to AppLanguage.ENGLISH,
            "EN_gb" to AppLanguage.ENGLISH,
            "zh-CN" to AppLanguage.SIMPLIFIED_CHINESE,
            "zh-Hans-SG" to AppLanguage.SIMPLIFIED_CHINESE,
            "zh-TW" to AppLanguage.TRADITIONAL_CHINESE,
            "zh-HK" to AppLanguage.TRADITIONAL_CHINESE,
            "zh-MO" to AppLanguage.TRADITIONAL_CHINESE,
            "zh-Hant" to AppLanguage.TRADITIONAL_CHINESE,
            "ja-JP" to AppLanguage.JAPANESE,
            "ko-KR" to AppLanguage.KOREAN,
            "ar-EG" to AppLanguage.ARABIC,
            "th-TH" to AppLanguage.THAI,
            "vi-VN" to AppLanguage.VIETNAMESE,
            "uk-UA" to AppLanguage.UKRAINIAN,
            "pt-BR" to AppLanguage.PORTUGUESE_BRAZIL,
            "pt-PT" to AppLanguage.PORTUGUESE_BRAZIL,
        )

        cases.forEach { (tag, expected) ->
            assertEquals("tag=$tag", expected, AppLanguage.fromLanguageTag(tag))
        }
    }

    @Test
    fun missingInvalidAndUnsupportedTagsFollowSystem() {
        listOf(null, "", "   ", "not a locale", "fr-FR", "de", "xx-invalid").forEach { tag ->
            assertEquals("tag=$tag", AppLanguage.SYSTEM, AppLanguage.fromLanguageTag(tag))
        }
    }

    @Test
    fun android13AndLaterUseThePlatformSelectionInsteadOfTheLegacyPreference() {
        assertEquals(
            AppLanguage.JAPANESE,
            resolveAppLanguage(33, listOf("ja-JP", "en-US"), storedTag = "uk"),
        )
        assertEquals(
            AppLanguage.SYSTEM,
            resolveAppLanguage(33, emptyList(), storedTag = "uk"),
        )
        assertEquals(
            AppLanguage.SYSTEM,
            resolveAppLanguage(34, listOf("fr-FR"), storedTag = "ja"),
        )
    }

    @Test
    fun android13UpgradeHandsOffAValidLegacyChoiceOnce() {
        val handoff = planLegacyLanguageHandoff(33, emptyList(), storedTag = "ja")

        assertEquals("ja", handoff.platformLanguageTag)
        assertTrue(handoff.clearLegacyPreference)
        assertEquals(
            AppLanguage.JAPANESE,
            resolveAppLanguage(33, listOf("ja"), storedTag = null),
        )
        assertEquals(
            LegacyLanguageHandoff(),
            planLegacyLanguageHandoff(33, listOf("ja"), storedTag = null),
        )
    }

    @Test
    fun existingPlatformChoiceWinsAndRetiresTheLegacyPreference() {
        val handoff = planLegacyLanguageHandoff(33, listOf("ko-KR"), storedTag = "ja")

        assertNull(handoff.platformLanguageTag)
        assertTrue(handoff.clearLegacyPreference)
        assertEquals(
            AppLanguage.KOREAN,
            resolveAppLanguage(33, listOf("ko-KR"), storedTag = null),
        )
    }

    @Test
    fun resettingToSystemAfterHandoffCannotRestoreTheLegacyChoice() {
        val handoff = planLegacyLanguageHandoff(33, emptyList(), storedTag = "ja")
        val migratedPlatformTags = listOf(requireNotNull(handoff.platformLanguageTag))
        // The app selected system in Settings (an empty platform list) while the old file is gone.
        val reset = planLegacyLanguageHandoff(33, emptyList(), storedTag = null)

        assertTrue(handoff.clearLegacyPreference)
        assertNull(reset.platformLanguageTag)
        assertFalse(reset.clearLegacyPreference)
        assertEquals(
            AppLanguage.SYSTEM,
            resolveAppLanguage(33, emptyList(), storedTag = null),
        )
        assertEquals(AppLanguage.JAPANESE, resolveAppLanguage(33, migratedPlatformTags, null))
    }

    @Test
    fun invalidLegacyTagDoesNotBecomeAPlatformSelection() {
        val handoff = planLegacyLanguageHandoff(33, emptyList(), storedTag = "fr-FR")

        assertNull(handoff.platformLanguageTag)
        assertFalse(handoff.clearLegacyPreference)
        assertEquals(AppLanguage.SYSTEM, resolveAppLanguage(33, emptyList(), storedTag = null))
    }

    @Test
    fun olderAndroidKeepsUsingTheLegacyPreferenceWithoutAHandoff() {
        val handoff = planLegacyLanguageHandoff(32, emptyList(), storedTag = "ja")

        assertEquals(LegacyLanguageHandoff(), handoff)
    }

    @Test
    fun olderAndroidUsesThePersistedSelectionAndFollowsSystemWhenItIsAbsent() {
        assertEquals(
            AppLanguage.TRADITIONAL_CHINESE,
            resolveAppLanguage(32, listOf("ja-JP"), storedTag = "zh-TW"),
        )
        assertEquals(
            AppLanguage.SYSTEM,
            resolveAppLanguage(29, listOf("ja-JP"), storedTag = null),
        )
        assertEquals(
            AppLanguage.SYSTEM,
            resolveAppLanguage(32, emptyList(), storedTag = "not-supported"),
        )
    }
}
