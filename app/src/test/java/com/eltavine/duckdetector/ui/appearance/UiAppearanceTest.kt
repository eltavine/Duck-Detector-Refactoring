package com.eltavine.duckdetector.ui.appearance

import androidx.datastore.preferences.core.mutablePreferencesOf
import androidx.datastore.preferences.core.stringPreferencesKey
import com.eltavine.duckdetector.core.designsystem.theme.DuckMiuixStyle
import io.github.xiaotong6666.uihelper.mode.UiMode
import org.junit.Assert.assertEquals
import org.junit.Test

class UiAppearanceTest {
    private val uiModeKey = stringPreferencesKey("ui_mode")
    private val miuixStyleKey = stringPreferencesKey("miuix_style")

    @Test
    fun firstMiuixSelectionUsesOs4WithoutChangingTheInitialSkin() {
        val preferences = mutablePreferencesOf()

        assertEquals(UiMode.Material, preferences.resolveUiAppearance(sdk = 29).mode)
        assertEquals(UiMode.Glasmio, preferences.resolveUiAppearance(sdk = 35).mode)

        preferences.selectUiMode(UiMode.Miuix)

        assertEquals(UiAppearance(UiMode.Miuix, DuckMiuixStyle.Os4), preferences.resolveUiAppearance(35))
        assertEquals("os4", preferences[miuixStyleKey])
    }

    @Test
    fun legacyMiuixUsersKeepOs3EvenIfTheySwitchSkinsBeforeOpeningTheSubmenu() {
        val preferences = mutablePreferencesOf(uiModeKey to "miuix")

        assertEquals(UiAppearance(UiMode.Miuix, DuckMiuixStyle.Os3), preferences.resolveUiAppearance(35))

        preferences.selectUiMode(UiMode.Material)
        assertEquals("os3", preferences[miuixStyleKey])
        preferences.selectUiMode(UiMode.Miuix)

        assertEquals(UiAppearance(UiMode.Miuix, DuckMiuixStyle.Os3), preferences.resolveUiAppearance(35))
    }

    @Test
    fun explicitMiuixStyleSurvivesAModeSwitchAndAFreshRead() {
        val preferences = mutablePreferencesOf()
        preferences.selectUiMode(UiMode.Miuix)
        preferences.selectMiuixStyle(DuckMiuixStyle.Os3)
        preferences.selectUiMode(UiMode.Fluent)
        assertEquals(UiAppearance(UiMode.Fluent, DuckMiuixStyle.Os3), preferences.resolveUiAppearance(35))

        preferences.selectUiMode(UiMode.Miuix)
        val reloaded = mutablePreferencesOf(
            uiModeKey to requireNotNull(preferences[uiModeKey]),
            miuixStyleKey to requireNotNull(preferences[miuixStyleKey]),
        )
        assertEquals(UiAppearance(UiMode.Miuix, DuckMiuixStyle.Os3), reloaded.resolveUiAppearance(35))
    }

    @Test
    fun staleSubmenuActionDoesNotChangeTheSavedMiuixVariantAfterLeavingMiuix() {
        val preferences = mutablePreferencesOf()
        preferences.selectUiMode(UiMode.Miuix)
        preferences.selectUiMode(UiMode.Material)
        preferences.selectMiuixStyle(DuckMiuixStyle.Os3)

        assertEquals(UiAppearance(UiMode.Material, DuckMiuixStyle.Os4), preferences.resolveUiAppearance(35))
    }
}
