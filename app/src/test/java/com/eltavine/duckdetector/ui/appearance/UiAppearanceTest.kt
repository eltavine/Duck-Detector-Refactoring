package com.eltavine.duckdetector.ui.appearance

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.mutablePreferencesOf
import androidx.datastore.preferences.core.stringPreferencesKey
import com.eltavine.duckdetector.core.designsystem.theme.DuckMiuixStyle
import com.eltavine.duckdetector.startup.legal.AgreementAcceptanceStore
import io.github.xiaotong6666.uihelper.mode.UiMode
import kotlin.random.Random
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class UiAppearanceTest {
    @get:Rule val folder = TemporaryFolder()

    private val uiModeKey = stringPreferencesKey("ui_mode")
    private val miuixStyleKey = stringPreferencesKey("miuix_style")

    @Test
    fun initialSelectionOnlyUsesSupportedStylesAndIsSavedBeforeConsent() = runTest {
        val commonStyles = setOf(UiMode.Fluent, UiMode.Material, UiMode.Miuix)
        for (sdk in listOf(29, 30, 31, 37)) {
            val migration = InitialUiModeMigration(sdk, Random(42)) { false }
            assertTrue(migration.shouldMigrate(emptyPreferences()))
            val selected = List(64) {
                val saved = migration.migrate(emptyPreferences())
                val appearance = saved.resolveUiAppearance(sdk)
                assertEquals(appearance.mode.value, saved[uiModeKey])
                assertFalse(migration.shouldMigrate(saved))
                if (appearance.mode == UiMode.Miuix) {
                    assertEquals("os4", saved[miuixStyleKey])
                }
                appearance.mode
            }
            val supported = if (sdk < 31) commonStyles else commonStyles + UiMode.Glasmio
            assertEquals(supported, selected.toSet())
        }
    }

    @Test
    fun unreadableAgreementDoesNotRandomizeAnUnsavedStyleOrGrantConsent() = runTest {
        val file = folder.newFile("agreement.preferences_pb")
        file.writeBytes(byteArrayOf(10, -1))
        val data = PreferenceDataStoreFactory.create(scope = backgroundScope) { file }
        val agreement = AgreementAcceptanceStore(data)
        val migration = InitialUiModeMigration(sdk = 35) { agreement.prefs.first().accepted }

        assertFalse(migration.shouldMigrate(emptyPreferences()))
        val states = agreement.prefs.map { it.accepted }.onEach { accepted ->
            if (accepted == null) {
                file.writeBytes(byteArrayOf())
                agreement.accept()
            }
        }.take(2).toList()
        assertEquals(listOf(null, true), states)
        assertFalse(migration.shouldMigrate(emptyPreferences()))
    }

    @Test
    fun existingInstallKeepsItsUnsavedDefault() = runTest {
        val migration = InitialUiModeMigration(sdk = 35) { true }
        assertFalse(migration.shouldMigrate(emptyPreferences()))
    }

    @Test
    fun savedSelectionSkipsInitializationEvenBeforeConsent() = runTest {
        val migration = InitialUiModeMigration(sdk = 35) { error("Saved mode should take precedence") }
        val preferences = mutablePreferencesOf(uiModeKey to "miuix")
        assertFalse(migration.shouldMigrate(preferences))
        preferences.selectUiMode(UiMode.Fluent)
        assertFalse(migration.shouldMigrate(preferences))
    }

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
