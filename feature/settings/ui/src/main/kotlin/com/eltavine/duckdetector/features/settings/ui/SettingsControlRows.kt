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

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.vector.ImageVector

@Immutable
internal class SettingsSwitchRow(
    val titleRes: Int,
    val summaryRes: Int,
    val icon: ImageVector,
    val checked: Boolean,
    val onCheckedChange: (Boolean) -> Unit,
)

/** Duck settings copy, state and actions shared by both native page layouts. */
internal class SettingsControlRows(
    val failStop: SettingsSwitchRow,
    val detection: List<SettingsSwitchRow>,
    val managePermissions: (() -> Unit)?,
    val gitHubAcceleration: SettingsSwitchRow,
    val automaticUpdateChecks: SettingsSwitchRow,
)

internal fun settingsControlRows(
    consentToggles: List<ConsentToggle>,
    failStopEnabled: Boolean,
    onFailStopChange: (Boolean) -> Unit,
    gitHubAccelerationEnabled: Boolean,
    onGitHubAccelerationChange: (Boolean) -> Unit,
    automaticUpdateChecksEnabled: Boolean,
    onAutomaticUpdateChecksChange: (Boolean) -> Unit,
): SettingsControlRows = SettingsControlRows(
    failStop = SettingsSwitchRow(
        titleRes = R.string.native_fail_stop_title,
        summaryRes = R.string.native_fail_stop_summary,
        icon = Icons.Rounded.Security,
        checked = failStopEnabled,
        onCheckedChange = onFailStopChange,
    ),
    detection = consentToggles.map { toggle ->
        SettingsSwitchRow(
            titleRes = toggle.setting.title,
            summaryRes = toggle.setting.summary,
            icon = toggle.setting.icon,
            checked = toggle.checked,
            onCheckedChange = toggle.onCheckedChange,
        )
    },
    managePermissions = consentToggles.firstNotNullOfOrNull { it.onManagePermissions },
    gitHubAcceleration = SettingsSwitchRow(
        titleRes = R.string.github_acceleration_title,
        summaryRes = R.string.github_acceleration_summary,
        icon = Icons.Rounded.Speed,
        checked = gitHubAccelerationEnabled,
        onCheckedChange = onGitHubAccelerationChange,
    ),
    automaticUpdateChecks = SettingsSwitchRow(
        titleRes = R.string.automatic_update_checks_title,
        summaryRes = R.string.automatic_update_checks_summary,
        icon = Icons.Rounded.SystemUpdate,
        checked = automaticUpdateChecksEnabled,
        onCheckedChange = onAutomaticUpdateChecksChange,
    ),
)
