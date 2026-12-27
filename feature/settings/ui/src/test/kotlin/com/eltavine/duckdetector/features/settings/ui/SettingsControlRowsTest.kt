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
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.SystemUpdate
import com.eltavine.duckdetector.core.ui.detector.ConsentSetting
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

class SettingsControlRowsTest {
    @Test
    fun keepsDetectionOrderCopyStateAndFirstPermissionAction() {
        val switches = mutableListOf<Boolean>()
        val progress = mutableListOf<Int>()
        val first = consent(1, false, onCheckedChange = { switches.add(it) })
        val second = consent(3, true, onManagePermissions = { progress.add(3) })
        val last = consent(5, false, onManagePermissions = { progress.add(5) })

        val rows = settingsControlRows(listOf(first, second, last), true, {}, false, {}, true, {})

        assertEquals(listOf(1, 3, 5), rows.detection.map { it.titleRes })
        assertEquals(listOf(2, 4, 6), rows.detection.map { it.summaryRes })
        assertEquals(listOf(false, true, false), rows.detection.map { it.checked })
        assertSame(first.setting.icon, rows.detection.first().icon)
        rows.detection.first().onCheckedChange(true)
        rows.managePermissions?.invoke()
        assertEquals(listOf(true), switches)
        assertEquals(listOf(3), progress)
    }

    @Test
    fun keepsNetworkSwitchesIndependentEvenWithoutDetectionRows() {
        val prior = settingsControlRows(emptyList(), true, {}, false, {}, true, {})
        val accelerationChanges = mutableListOf<Boolean>()
        val updateChanges = mutableListOf<Boolean>()
        val failStopChanges = mutableListOf<Boolean>()
        val current = settingsControlRows(
            consentToggles = emptyList(),
            failStopEnabled = false,
            onFailStopChange = { failStopChanges.add(it) },
            gitHubAccelerationEnabled = true,
            onGitHubAccelerationChange = { accelerationChanges.add(it) },
            automaticUpdateChecksEnabled = false,
            onAutomaticUpdateChecksChange = { updateChanges.add(it) },
        )

        assertEquals(true, prior.failStop.checked)
        assertEquals(false, current.failStop.checked)
        current.failStop.onCheckedChange(true)
        assertEquals(listOf(true), failStopChanges)
        assertEquals(false, prior.gitHubAcceleration.checked)
        assertEquals(true, current.gitHubAcceleration.checked)
        assertEquals(emptyList<SettingsSwitchRow>(), current.detection)
        assertNull(current.managePermissions)
        assertEquals(R.string.github_acceleration_title, current.gitHubAcceleration.titleRes)
        assertEquals(R.string.github_acceleration_summary, current.gitHubAcceleration.summaryRes)
        assertEquals(Icons.Rounded.Speed, current.gitHubAcceleration.icon)
        assertEquals(true, prior.automaticUpdateChecks.checked)
        assertEquals(false, current.automaticUpdateChecks.checked)
        assertEquals(R.string.automatic_update_checks_title, current.automaticUpdateChecks.titleRes)
        assertEquals(R.string.automatic_update_checks_summary, current.automaticUpdateChecks.summaryRes)
        assertEquals(Icons.Rounded.SystemUpdate, current.automaticUpdateChecks.icon)
        current.gitHubAcceleration.onCheckedChange(false)
        current.automaticUpdateChecks.onCheckedChange(true)
        assertEquals(listOf(false), accelerationChanges)
        assertEquals(listOf(true), updateChanges)
        assertEquals(listOf(true), failStopChanges)
    }

    private fun consent(
        title: Int,
        checked: Boolean,
        onManagePermissions: (() -> Unit)? = null,
        onCheckedChange: (Boolean) -> Unit = {},
    ): ConsentToggle = ConsentToggle(
        setting = ConsentSetting(
            icon = Icons.Rounded.AdminPanelSettings,
            title = title,
            summary = title + 1,
            footer = 0,
        ),
        checked = checked,
        onCheckedChange = onCheckedChange,
        onManagePermissions = onManagePermissions,
    )
}
