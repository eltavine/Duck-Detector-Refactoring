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

package com.eltavine.duckdetector.features.lsposed.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.ContextLine
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.model.ContextItemModel
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderMetricKind
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderOverviewModel
import com.eltavine.duckdetector.features.lsposed.ui.R
import io.github.xiaotong6666.uihelper.adaptive.adaptiveBodyStyle
import io.github.xiaotong6666.uihelper.adaptive.adaptiveHeadlineStyle

@Composable
internal fun LSPosedClassLoaderSection(
    overview: LSPosedClassLoaderOverviewModel,
    showDivider: Boolean,
) {
    DetectorSectionFrame(
        stateKey = "lsposed.classloader_census",
        title = stringResource(R.string.lsposed_section_classloader_census),
        icon = Icons.Rounded.Layers,
        severity = highestSectionSeverity(overview.metrics.map { it.status }),
        showDivider = showDivider,
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                overview.metrics.forEachIndexed { index, metric ->
                    if (index > 0) {
                        DetectorHairline()
                    }
                    val appearance = rememberStatusAppearance(metric.status)
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        DuckIcon(
                            imageVector = appearance.icon,
                            contentDescription = null,
                            tint = appearance.iconTint,
                            modifier = Modifier.size(16.dp),
                        )
                        WrapSafeText(
                            text = metricLabel(metric.kind),
                            modifier = Modifier.weight(1f),
                            style = adaptiveBodyStyle(MaterialTheme.typography.bodyMedium),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        WrapSafeText(
                            text = metric.value,
                            style = adaptiveHeadlineStyle(MaterialTheme.typography.titleMedium),
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                }
            }

            if (overview.showScopeVerificationHint) {
                ContextLine(
                    item = ContextItemModel(
                        label = stringResource(R.string.lsposed_scope_hint_label),
                        value = stringResource(R.string.lsposed_scope_hint_body),
                    ),
                )
            }
        }
    }
}

@Composable
private fun metricLabel(kind: LSPosedClassLoaderMetricKind): String = when (kind) {
    LSPosedClassLoaderMetricKind.ART_CLASSLINKER -> stringResource(R.string.lsposed_metric_art_classlinker)
    LSPosedClassLoaderMetricKind.JVM_REACHABLE -> stringResource(R.string.lsposed_metric_jvm_reachable)
    LSPosedClassLoaderMetricKind.CENSUS_GAP -> stringResource(R.string.lsposed_metric_census_gap)
}
