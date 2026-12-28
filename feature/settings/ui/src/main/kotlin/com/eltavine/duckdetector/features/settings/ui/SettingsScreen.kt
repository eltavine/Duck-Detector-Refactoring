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

package com.eltavine.duckdetector.features.settings.ui

import com.eltavine.duckdetector.core.designsystem.theme.availableDuckStyles
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.overscroll
import androidx.compose.foundation.rememberOverscrollEffect
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.runtime.Composable
import com.eltavine.duckdetector.core.designsystem.theme.LocalFluentCoolMicaState
import io.github.xiaotong6666.uihelper.adaptive.UiContentSpacing
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckMiuixStyle
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.features.settings.presentation.model.AppLanguage
import com.eltavine.duckdetector.features.settings.presentation.model.SettingsUiState
import com.eltavine.duckdetector.features.settings.ui.components.AboutSection
import com.eltavine.duckdetector.features.settings.ui.components.ConsentPermissionButton
import com.eltavine.duckdetector.features.settings.ui.components.ContributorNameWordmark
import com.eltavine.duckdetector.features.settings.ui.components.ContributorsSection
import com.eltavine.duckdetector.features.settings.ui.components.ImportantSection
import com.eltavine.duckdetector.features.settings.ui.components.LanguageSettingItem
import com.eltavine.duckdetector.features.settings.ui.components.SettingsGroup
import com.eltavine.duckdetector.features.settings.ui.components.SettingsSection
import com.eltavine.duckdetector.features.settings.ui.components.SettingsSwitchItem
import com.eltavine.duckdetector.features.settings.ui.components.UiStyleSettingItem
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.chrome.GlasmioLazyPage
import io.github.xiaotong6666.uihelper.common.boundedItem
import io.github.xiaotong6666.uihelper.adaptive.NativeSettingsSegmentedGroup
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode

@Composable
fun SettingsScreen(
    uiState: SettingsUiState,
    consentToggles: List<ConsentToggle>,
    onCheckForUpdates: () -> Unit,
    onAutomaticUpdateChecksChange: (Boolean) -> Unit,
    onGitHubAccelerationChange: (Boolean) -> Unit,
    onFailStopChange: (Boolean) -> Unit,
    onUiModeChange: (UiMode) -> Unit,
    miuixStyle: DuckMiuixStyle,
    onMiuixStyleChange: (DuckMiuixStyle) -> Unit,
    onAppLanguageChange: (AppLanguage) -> Unit,
    onOpenLicenses: () -> Unit,
    modifier: Modifier = Modifier,
    scaffoldPadding: PaddingValues,
    pageModifier: Modifier = Modifier,
) {
    val uiMode = LocalUiMode.current
    val controlRows = settingsControlRows(
        consentToggles = consentToggles,
        failStopEnabled = uiState.failStopEnabled,
        onFailStopChange = onFailStopChange,
        gitHubAccelerationEnabled = uiState.gitHubAccelerationEnabled,
        onGitHubAccelerationChange = onGitHubAccelerationChange,
        automaticUpdateChecksEnabled = uiState.automaticUpdateChecksEnabled,
        onAutomaticUpdateChecksChange = onAutomaticUpdateChecksChange,
    )
    AdaptiveContent(
        miuix = {
            SettingsMiuixPage(
                uiState = uiState,
                miuixStyle = miuixStyle,
                controlRows = controlRows,
                onCheckForUpdates = onCheckForUpdates,
                onUiModeChange = onUiModeChange,
                onMiuixStyleChange = onMiuixStyleChange,
                onAppLanguageChange = onAppLanguageChange,
                onOpenLicenses = onOpenLicenses,
                scaffoldPadding = scaffoldPadding,
                pageModifier = pageModifier,
            )
        },
        material = {
            SettingsPage(
                uiState = uiState,
                uiMode = uiMode,
                controlRows = controlRows,
                onCheckForUpdates = onCheckForUpdates,
                onUiModeChange = onUiModeChange,
                onAppLanguageChange = onAppLanguageChange,
                onOpenLicenses = onOpenLicenses,
                modifier = modifier,
                scaffoldPadding = scaffoldPadding,
            )
        },
    )
}

@Composable
private fun SettingsPage(
    uiState: SettingsUiState,
    uiMode: UiMode,
    controlRows: SettingsControlRows,
    onCheckForUpdates: () -> Unit,
    onUiModeChange: (UiMode) -> Unit,
    onAppLanguageChange: (AppLanguage) -> Unit,
    onOpenLicenses: () -> Unit,
    modifier: Modifier = Modifier,
    scaffoldPadding: PaddingValues,
) {
    val spacing = UiContentSpacing.current
    val glass = uiMode == UiMode.Glasmio
    val appearance: @Composable () -> Unit = {
        SettingsSection(title = stringResource(R.string.settings_section_appearance)) {
            val styles = availableDuckStyles()
            if (uiMode == UiMode.Fluent) {
                val coolMicaState = LocalFluentCoolMicaState.current
                NativeSettingsSegmentedGroup {
                    item(key = "ui-style") {
                        UiStyleSettingItem(
                            title = stringResource(R.string.settings_ui_style_title),
                            description = stringResource(R.string.settings_ui_style_description),
                            items = styles.map { stringResource(it.settingsStyleLabelRes()) },
                            selectedIndex = styles.indexOf(uiMode),
                            onItemSelected = { onUiModeChange(styles[it]) },
                        )
                    }
                    item(key = "fluent-cool-mica") {
                        SettingsSwitchItem(
                            SettingsSwitchRow(
                                titleRes = R.string.settings_fluent_cool_mica_title,
                                summaryRes = R.string.settings_fluent_cool_mica_summary,
                                icon = Icons.Rounded.Palette,
                                checked = coolMicaState.enabled,
                                onCheckedChange = coolMicaState.onEnabledChange,
                            ),
                        )
                    }
                }
            } else {
                SettingsGroup {
                    UiStyleSettingItem(
                        title = stringResource(R.string.settings_ui_style_title),
                        description = stringResource(R.string.settings_ui_style_description),
                        items = styles.map { stringResource(it.settingsStyleLabelRes()) },
                        selectedIndex = styles.indexOf(uiMode),
                        onItemSelected = { onUiModeChange(styles[it]) },
                    )
                }
            }
        }
    }
    val language: @Composable () -> Unit = {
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
    val detection: @Composable () -> Unit = {
        SettingsSection(title = stringResource(R.string.settings_section_detection)) {
            NativeSettingsSegmentedGroup {
                item(key = "native-fail-stop") { SettingsSwitchItem(controlRows.failStop) }
                controlRows.detection.forEach { row ->
                    item(key = row.titleRes) { SettingsSwitchItem(row) }
                }
                controlRows.managePermissions?.let {
                    item(key = "manage-permissions") { ConsentPermissionButton(onClick = it) }
                }
            }
        }
    }
    val network: @Composable () -> Unit = {
        SettingsSection(title = stringResource(R.string.settings_section_network)) {
            NativeSettingsSegmentedGroup {
                item(key = "github-acceleration") { SettingsSwitchItem(controlRows.gitHubAcceleration) }
                item(key = "automatic-update-checks") { SettingsSwitchItem(controlRows.automaticUpdateChecks) }
            }
        }
    }
    val about: @Composable () -> Unit = {
        AboutSection(
            uiState = uiState,
            onCheckForUpdates = onCheckForUpdates,
            onOpenLicenses = onOpenLicenses,
        )
    }
    if (glass) {
        GlasmioLazyPage(contentPadding = scaffoldPadding, modifier = modifier, sectionSpacing = spacing.settingsGlasmioSectionGap) {
            boundedItem(key = "appearance", maxWidth = 720.dp) { appearance() }
            boundedItem(key = "language", maxWidth = 720.dp) { language() }
            boundedItem(key = "detection", maxWidth = 720.dp) { detection() }
            boundedItem(key = "network", maxWidth = 720.dp) { network() }
            boundedItem(key = "important", maxWidth = 720.dp) { ImportantSection() }
            boundedItem(key = "about", maxWidth = 720.dp) { about() }
            boundedItem(key = "contributors", maxWidth = 720.dp) { ContributorsSection() }
            boundedItem(key = "wordmark", maxWidth = 720.dp) { ContributorNameWordmark() }
            item(key = "end") { Spacer(Modifier.height(spacing.settingsContentEnd)) }
        }
    } else {
        val materialOverscrollEffect = rememberOverscrollEffect()
        val scrollState = rememberScrollState()
        Box(modifier.fillMaxSize().background(DuckTheme.palette.groupedBackground).overscroll(materialOverscrollEffect)) {
            Column(
                modifier = Modifier.fillMaxSize().padding(scaffoldPadding)
                    .verticalScroll(scrollState, overscrollEffect = materialOverscrollEffect)
                    .padding(horizontal = spacing.materialHorizontal, vertical = spacing.settingsMaterialVertical),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Column(
                    modifier = Modifier.widthIn(max = 720.dp).fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(spacing.settingsMaterialSectionGap),
                ) {
                    appearance()
                    language()
                    detection()
                    network()
                    ImportantSection()
                    about()
                    ContributorsSection()
                    ContributorNameWordmark()
                    Spacer(Modifier.height(spacing.settingsContentEnd))
                }
            }
        }
    }
}
