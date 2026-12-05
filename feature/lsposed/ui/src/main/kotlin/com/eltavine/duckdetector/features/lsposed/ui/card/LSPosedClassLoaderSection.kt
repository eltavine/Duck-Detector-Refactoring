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
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.ContextLine
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.MetricChip
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.model.ContextItemModel
import com.eltavine.duckdetector.core.ui.model.MetricChipModel
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderMetricKind
import com.eltavine.duckdetector.features.lsposed.presentation.model.LSPosedClassLoaderOverviewModel
import com.eltavine.duckdetector.features.lsposed.ui.R

@OptIn(ExperimentalLayoutApi::class)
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
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                overview.metrics.forEach { metric ->
                    MetricChip(
                        chip = MetricChipModel(
                            label = metricLabel(metric.kind),
                            value = metric.value,
                            status = metric.status,
                        ),
                    )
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
    LSPosedClassLoaderMetricKind.DETACHED_IN_ART -> stringResource(R.string.lsposed_metric_detached_art)
}
