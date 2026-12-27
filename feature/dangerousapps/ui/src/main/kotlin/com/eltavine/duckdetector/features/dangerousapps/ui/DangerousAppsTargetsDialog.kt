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

package com.eltavine.duckdetector.features.dangerousapps.ui

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import com.eltavine.duckdetector.core.ui.components.GroupedDetailMetric
import com.eltavine.duckdetector.core.ui.components.GroupedDetailRow
import com.eltavine.duckdetector.core.ui.components.groupedDetailsContent
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsTargetsDialogCopy
import io.github.xiaotong6666.uihelper.dialog.AdaptiveShellLazyDetailsDialog

@Composable
internal fun DangerousAppsTargetsDialog(
    show: Boolean,
    copy: DangerousAppsTargetsDialogCopy,
    onDismiss: () -> Unit,
) {
    val groups = copy.groups.associate { group ->
        val label = group.label.resolve()
        label to group.targets.mapIndexed { index, target ->
            val packageName = target.packageName.resolve()
            GroupedDetailRow(
                title = target.appName.resolve(),
                summary = packageName,
                key = "$packageName:$index",
            )
        }
    }
    val metrics = listOf(
        GroupedDetailMetric(
            value = copy.targetsMetricValue.resolve(),
            label = copy.targetsMetricLabel.resolve(),
        ),
        GroupedDetailMetric(
            value = copy.categoriesMetricValue.resolve(),
            label = copy.categoriesMetricLabel.resolve(),
        ),
    )
    val overviewTitle = copy.overviewLabel.resolve()

    AdaptiveShellLazyDetailsDialog(
        show = show,
        title = copy.title.resolve(),
        summary = copy.summary.resolve(),
        icon = Icons.Rounded.Apps,
        closeLabel = copy.closeLabel.resolve(),
        onDismiss = onDismiss,
        materialTitleStyle = MaterialTheme.typography.titleLarge,
    ) {
        groupedDetailsContent(
            overviewTitle = overviewTitle,
            metrics = { metrics },
            groups = groups,
        )
    }
}
