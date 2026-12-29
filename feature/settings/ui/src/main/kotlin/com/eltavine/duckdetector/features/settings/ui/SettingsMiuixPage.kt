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

import com.eltavine.duckdetector.core.designsystem.theme.DuckMiuixStyle
import com.eltavine.duckdetector.features.settings.presentation.model.AppLanguage
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.features.settings.presentation.model.SettingsUiState
import com.eltavine.duckdetector.features.settings.ui.components.AboutSection
import com.eltavine.duckdetector.features.settings.ui.components.ContributorNameWordmark
import com.eltavine.duckdetector.features.settings.ui.components.ContributorsSection
import com.eltavine.duckdetector.features.settings.ui.components.ImportantSection
import com.eltavine.duckdetector.features.settings.ui.components.LanguageSettingItem
import com.eltavine.duckdetector.features.settings.ui.components.MiuixStyleSettingItem
import com.eltavine.duckdetector.features.settings.ui.components.ConsentPermissionButton
import com.eltavine.duckdetector.features.settings.ui.components.SettingsGroup
import com.eltavine.duckdetector.features.settings.ui.components.SettingsSection
import com.eltavine.duckdetector.features.settings.ui.components.SettingsSwitchItem
import io.github.xiaotong6666.uihelper.adaptive.adaptiveVerticalScrollFeedback
import io.github.xiaotong6666.uihelper.adaptive.UiContentSpacing
import io.github.xiaotong6666.uihelper.mode.UiMode

/** Native MIUIX page: the navigation shell provides the collapsing top bar and bottom bar. */
@Composable
internal fun SettingsMiuixPage(
    uiState: SettingsUiState,
    miuixStyle: DuckMiuixStyle,
    controlRows: SettingsControlRows,
    onCheckForUpdates: () -> Unit,
    onUiModeChange: (UiMode) -> Unit,
    onMiuixStyleChange: (DuckMiuixStyle) -> Unit,
    onAppLanguageChange: (AppLanguage) -> Unit,
    onOpenLicenses: () -> Unit,
    scaffoldPadding: PaddingValues,
    pageModifier: Modifier,
) {
    val spacing = UiContentSpacing.current
    val direction = LocalLayoutDirection.current
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            // Keep this modifier ordering so overscroll owns the elastic top-edge gesture first,
            // then the top-bar nested-scroll connection observes the
            // remaining content scroll. This prevents the rebound leg from collapsing the title.
            .adaptiveVerticalScrollFeedback()
            .then(pageModifier),
        overscrollEffect = null,
        verticalArrangement = Arrangement.spacedBy(spacing.settingsItemGap),
        contentPadding = PaddingValues(
            start = scaffoldPadding.calculateStartPadding(direction) + spacing.miuixHorizontal,
            top = scaffoldPadding.calculateTopPadding() + spacing.pageTop,
            end = scaffoldPadding.calculateEndPadding(direction) + spacing.miuixHorizontal,
            bottom = scaffoldPadding.calculateBottomPadding() + spacing.settingsBottom,
        ),
    ) {
        item(key = "appearance") {
            SettingsSection(title = stringResource(R.string.settings_section_appearance)) {
                SettingsGroup {
                    MiuixStyleSettingItem(
                        selectedStyle = miuixStyle,
                        onUiModeChange = onUiModeChange,
                        onMiuixStyleChange = onMiuixStyleChange,
                    )
                }
            }
        }
        item(key = "language") {
            SettingsSection(title = stringResource(R.string.settings_section_language)) {
                val languages = AppLanguage.entries
                SettingsGroup {
                    LanguageSettingItem(
                        title = stringResource(R.string.settings_language_title),
                        description = stringResource(R.string.settings_language_description),
                        items = languages.map { stringResource(it.settingsLanguageLabelRes()) },
                        selectedIndex = languages.indexOf(uiState.appLanguage),
                        onItemSelected = { onAppLanguageChange(languages[it]) },
                    )
                }
            }
        }
        item(key = "detection-options") {
            SettingsSection(title = stringResource(R.string.settings_section_detection)) {
                SettingsGroup {
                    SettingsSwitchItem(controlRows.failStop)
                    controlRows.detection.forEach { row -> SettingsSwitchItem(row) }
                    controlRows.managePermissions?.let {
                        ConsentPermissionButton(onClick = it)
                    }
                }
            }
        }
        item(key = "network") {
            SettingsSection(title = stringResource(R.string.settings_section_network)) {
                SettingsGroup {
                    SettingsSwitchItem(controlRows.gitHubAcceleration)
                    SettingsSwitchItem(controlRows.automaticUpdateChecks)
                }
            }
        }
        item(key = "important") { ImportantSection() }
        item(key = "about") {
            AboutSection(
                uiState = uiState,
                onCheckForUpdates = onCheckForUpdates,
                onOpenLicenses = onOpenLicenses,
            )
        }
        item(key = "contributors") { ContributorsSection(modifier = Modifier.fillMaxWidth()) }
        item(key = "wordmark") { ContributorNameWordmark() }
    }
}
