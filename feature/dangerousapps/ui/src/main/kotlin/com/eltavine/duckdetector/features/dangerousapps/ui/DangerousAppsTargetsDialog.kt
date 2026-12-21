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
import androidx.compose.runtime.remember
import androidx.compose.ui.res.stringResource
import com.eltavine.duckdetector.core.ui.components.GroupedDetailMetric
import com.eltavine.duckdetector.core.ui.components.GroupedDetailRow
import com.eltavine.duckdetector.core.ui.components.groupedDetailsContent
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsTargetAppModel
import io.github.xiaotong6666.uihelper.dialog.AdaptiveShellLazyDetailsDialog

@Composable
internal fun DangerousAppsTargetsDialog(
    show: Boolean,
    targets: List<DangerousAppsTargetAppModel>,
    onDismiss: () -> Unit,
) {
    val categoryCount = targets.map { it.category }.distinct().size
    val groupedTargets = remember(targets) { targets.groupBy { it.category } }
    val targetLabel = stringResource(R.string.target_app_list_targets)
    val categoryLabel = stringResource(R.string.target_app_list_categories)
    val overviewLabel = stringResource(R.string.target_app_list_overview)

    AdaptiveShellLazyDetailsDialog(
        show = show,
        title = stringResource(R.string.target_app_list_title),
        summary = stringResource(R.string.target_app_list_summary),
        icon = Icons.Rounded.Apps,
        closeLabel = stringResource(R.string.target_app_list_close),
        onDismiss = onDismiss,
        materialTitleStyle = MaterialTheme.typography.titleLarge,
    ) {
        groupedDetailsContent(
            overviewTitle = overviewLabel,
            metrics = {
                listOf(
                    GroupedDetailMetric(value = targets.size.toString(), label = targetLabel),
                    GroupedDetailMetric(value = categoryCount.toString(), label = categoryLabel),
                )
            },
            groups = groupedTargets.mapValues { (_, categoryTargets) ->
                categoryTargets.mapIndexed { index, target ->
                    GroupedDetailRow(
                        title = target.appName,
                        summary = target.packageName,
                        key = "${target.packageName}:$index",
                    )
                }
            },
        )
    }
}
