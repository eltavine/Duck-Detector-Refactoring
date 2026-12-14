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

package com.eltavine.duckdetector.ui

import com.eltavine.duckdetector.core.ui.openExternalUri
import androidx.compose.ui.platform.LocalContext
import androidx.compose.material.icons.rounded.Send
import io.github.xiaotong6666.uihelper.chrome.NavigationShellAction
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Home as HomeOutline
import androidx.compose.material.icons.outlined.Settings as SettingsOutline
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.R
import com.eltavine.duckdetector.features.dashboard.presentation.model.ScanHistoryCounts
import com.eltavine.duckdetector.features.dashboard.ui.DashboardTelegramAction
import com.eltavine.duckdetector.features.dashboard.ui.DashboardTopBarBrandIcon
import io.github.xiaotong6666.uihelper.chrome.NavigationShellItem
import io.github.xiaotong6666.uihelper.chrome.NavigationShellPagerGesturePolicy

@Composable
internal fun appNavigationItems(scanHistory: ScanHistoryCounts): List<NavigationShellItem> {
    val context = LocalContext.current
    return listOf(
    NavigationShellItem(
        title = stringResource(R.string.navigation_home),
        topBarTitle = "Duck Detector",
        compactTopBarTitle = "Duck Detector",
        icon = Icons.Outlined.HomeOutline,
        selectedIcon = Icons.Rounded.Home,
        leadingContent = { DashboardTopBarBrandIcon(scanHistory) },
        largeTitleLeadingContent = { DashboardTopBarBrandIcon(scanHistory) },
        materialTitleContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                DashboardTopBarBrandIcon(scanHistory)
                Spacer(modifier = Modifier.size(10.dp))
                Text("Duck Detector", maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        },
        trailingContent = { DashboardTelegramAction() },
        action = NavigationShellAction(Icons.Rounded.Send, "Telegram") { openExternalUri(context, "https://t.me/duck_detector"); Unit },
    ),
    NavigationShellItem(
        title = stringResource(R.string.navigation_settings),
        topBarTitle = stringResource(com.eltavine.duckdetector.features.settings.ui.R.string.settings_title),
        icon = Icons.Outlined.SettingsOutline,
        selectedIcon = Icons.Rounded.Settings,
        pagerGesturePolicy = NavigationShellPagerGesturePolicy.RegionAware,
    ),
)
}
