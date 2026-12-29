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

package com.eltavine.duckdetector.features.memory.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.HighlightRow
import com.eltavine.duckdetector.core.ui.components.MetricChip
import com.eltavine.duckdetector.core.ui.components.highestSectionSeverity
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.model.HighlightItemModel
import com.eltavine.duckdetector.core.ui.model.MetricChipModel
import com.eltavine.duckdetector.features.memory.presentation.copy.MemoryIntegrityOverviewCopy

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun MemoryIntegritySection(
    title: String,
    overview: MemoryIntegrityOverviewCopy,
    showDivider: Boolean,
) {
    DetectorSectionFrame(
        stateKey = "memory.integrity_overview",
        title = title,
        icon = Icons.Rounded.VerifiedUser,
        severity = highestSectionSeverity(
            overview.metrics.map { it.status } + overview.findingRows.map { it.status },
        ),
        showDivider = showDivider,
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            overview.alert?.let { alert ->
                HighlightRow(
                    item = HighlightItemModel(
                        title = alert.title.resolve(),
                        detail = alert.detail.resolve(),
                        status = alert.status,
                    ),
                )
            }

            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                overview.metrics.forEach { metric ->
                    MetricChip(
                        chip = MetricChipModel(
                            label = metric.label.resolve(),
                            value = metric.value.resolve(),
                            status = metric.status,
                        ),
                    )
                }
            }

            if (overview.findingRows.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
                    overview.findingRows.forEachIndexed { index, row ->
                        MemoryDetailRow(row = row)
                        if (index < overview.findingRows.lastIndex) {
                            DetectorHairline()
                        }
                    }
                }
            }
        }
    }
}
