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

import io.github.xiaotong6666.uihelper.chrome.BindAdaptivePageScroll
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveSingleChoiceButtonGroup
import com.eltavine.duckdetector.core.designsystem.theme.duckStyleLabel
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
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.features.settings.presentation.model.SettingsUiState
import com.eltavine.duckdetector.features.settings.ui.components.AboutSection
import com.eltavine.duckdetector.features.settings.ui.components.ConsentSettingItem
import com.eltavine.duckdetector.features.settings.ui.components.ConsentPermissionButton
import com.eltavine.duckdetector.features.settings.ui.components.ContributorNameWordmark
import com.eltavine.duckdetector.features.settings.ui.components.ContributorsSection
import com.eltavine.duckdetector.features.settings.ui.components.ImportantSection
import com.eltavine.duckdetector.features.settings.ui.components.SettingsGroup
import com.eltavine.duckdetector.features.settings.ui.components.SettingsSection
import com.eltavine.duckdetector.features.settings.ui.components.SettingsSwitchItem
import com.eltavine.duckdetector.features.settings.ui.components.UiStyleSettingItem
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveContent
import io.github.xiaotong6666.uihelper.adaptive.NativeSettingsSegmentedGroup
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode

@Composable
fun SettingsScreen(
    uiState: SettingsUiState,
    consentToggles: List<ConsentToggle>,
    onCheckForUpdates: () -> Unit,
    onGitHubAccelerationChange: (Boolean) -> Unit,
    onUiModeChange: (UiMode) -> Unit,
    onOpenLicenses: () -> Unit,
    modifier: Modifier = Modifier,
    scaffoldPadding: PaddingValues,
    pageModifier: Modifier = Modifier,
) {
    val uiMode = LocalUiMode.current
    AdaptiveContent(
        miuix = {
            SettingsMiuixPage(
                uiState = uiState,
                uiMode = uiMode,
                consentToggles = consentToggles,
                onCheckForUpdates = onCheckForUpdates,
                onGitHubAccelerationChange = onGitHubAccelerationChange,
                onUiModeChange = onUiModeChange,
                onOpenLicenses = onOpenLicenses,
                scaffoldPadding = scaffoldPadding,
                pageModifier = pageModifier,
            )
        },
        material = {
            SettingsPage(
                uiState = uiState,
                uiMode = uiMode,
                consentToggles = consentToggles,
                onCheckForUpdates = onCheckForUpdates,
                onGitHubAccelerationChange = onGitHubAccelerationChange,
                onUiModeChange = onUiModeChange,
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
    consentToggles: List<ConsentToggle>,
    onCheckForUpdates: () -> Unit,
    onGitHubAccelerationChange: (Boolean) -> Unit,
    onUiModeChange: (UiMode) -> Unit,
    onOpenLicenses: () -> Unit,
    modifier: Modifier = Modifier,
    scaffoldPadding: PaddingValues,
) {
    val materialOverscrollEffect = rememberOverscrollEffect()
    val glass = uiMode == UiMode.Glasmio
    val scrollState = rememberScrollState()
    BindAdaptivePageScroll(scrollState)
    Box(
        modifier = modifier
            .fillMaxSize()
            .background(DuckTheme.palette.groupedBackground)
            .overscroll(materialOverscrollEffect),
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .then(if (glass) Modifier else Modifier.padding(scaffoldPadding))
                .verticalScroll(scrollState, overscrollEffect = materialOverscrollEffect)
                .then(if (glass) Modifier.padding(scaffoldPadding) else Modifier)
                .padding(horizontal = 16.dp, vertical = 20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Column(
                modifier = Modifier
                    .widthIn(max = 720.dp)
                    .fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(24.dp),
            ) {
                SettingsSection(title = stringResource(R.string.settings_section_appearance)) {
                    val styles = availableDuckStyles()
                    SettingsGroup {
                        if (glass) {
                            AdaptiveSingleChoiceButtonGroup(
                                labels = styles.map { it.duckStyleLabel },
                                selectedIndex = styles.indexOf(uiMode),
                                onSelectedIndexChange = { onUiModeChange(styles[it]) },
                                modifier = Modifier.padding(12.dp),
                            )
                        } else UiStyleSettingItem(
                            title = stringResource(R.string.settings_ui_style_title),
                            description = stringResource(R.string.settings_ui_style_description),
                            items = styles.map { it.duckStyleLabel },
                            selectedIndex = styles.indexOf(uiMode),
                            onItemSelected = { onUiModeChange(styles[it]) },
                        )
                    }
                }

                if (consentToggles.isNotEmpty()) {
                    val managePermissions = consentToggles.firstNotNullOfOrNull { it.onManagePermissions }
                    SettingsSection(title = stringResource(R.string.settings_section_detection)) {
                        if (glass) {
                            SettingsGroup {
                                consentToggles.forEach { ConsentSettingItem(it) }
                                managePermissions?.let { ConsentPermissionButton(onClick = it) }
                            }
                        } else NativeSettingsSegmentedGroup {
                            consentToggles.forEach { toggle ->
                                item(key = toggle.setting.title) {
                                    ConsentSettingItem(toggle = toggle)
                                }
                            }
                            managePermissions?.let {
                                item(key = "manage-permissions") {
                                    ConsentPermissionButton(onClick = it)
                                }
                            }
                        }
                    }
                }

                SettingsSection(title = stringResource(R.string.settings_section_network)) {
                    SettingsGroup {
                        SettingsSwitchItem(
                            headline = stringResource(R.string.github_acceleration_title),
                            summary = stringResource(R.string.github_acceleration_summary),
                            icon = Icons.Rounded.Speed,
                            checked = uiState.gitHubAccelerationEnabled,
                            onCheckedChange = onGitHubAccelerationChange,
                        )
                    }
                }

                ImportantSection()

                AboutSection(
                    uiState = uiState,
                    onCheckForUpdates = onCheckForUpdates,
                    onOpenLicenses = onOpenLicenses,
                )

                ContributorsSection()
                ContributorNameWordmark()
                Spacer(modifier = Modifier.height(20.dp))
            }
        }
    }
}
