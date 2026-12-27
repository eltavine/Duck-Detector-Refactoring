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

package com.eltavine.duckdetector.features.locationrisk.ui.card

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.Info
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.components.*
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.features.locationrisk.presentation.model.LocationRiskCardModel

@Composable
internal fun LocationRiskDetectorCard(model: LocationRiskCardModel, modifier: Modifier = Modifier) {
    val copy = model.copy
    val title = copy.title.resolve()
    val subtitle = copy.subtitle.resolve()
    val verdict = copy.verdict.resolve()
    val summary = copy.summary.resolve()
    CompositionLocalProvider(
        LocalDetectorCopyScope provides DetectorCopyScope.Resolved,
    ) {
        DetectorCardFrame(
            title = title,
            subtitle = subtitle,
            status = model.status,
            verdict = verdict,
            summary = summary,
            leadingIcon = Icons.Rounded.LocationOn,
            modifier = modifier,
            headerFacts = {
                val facts = copy.headerFacts
                if (facts.size == 4) {
                    DetectorFactPairsRow(
                        topStart = DetectorFact(
                            facts[0].label.resolve(),
                            facts[0].value.resolve(),
                            facts[0].status,
                        ),
                        bottomStart = DetectorFact(
                            facts[1].label.resolve(),
                            facts[1].value.resolve(),
                            facts[1].status,
                        ),
                        topEnd = DetectorFact(
                            facts[2].label.resolve(),
                            facts[2].value.resolve(),
                            facts[2].status,
                        ),
                        bottomEnd = DetectorFact(
                            facts[3].label.resolve(),
                            facts[3].value.resolve(),
                            facts[3].status,
                        ),
                    )
                }
            },
        ) {
            DetectorSectionGroup {
                copy.sections.forEachIndexed { index, section ->
                    item(visible = section.rows.isNotEmpty()) {
                        DetectorSectionFrame(
                            stateKey = "locationrisk.${section.key.id}",
                            title = section.title.resolve(),
                            icon = Icons.Rounded.Info,
                            severity = highestSectionSeverity(section.rows.map { it.status }),
                            showDivider = index < copy.sections.lastIndex,
                        ) {
                            section.rows.forEachIndexed { rowIndex, row ->
                                DetectorDetailRowBlock(
                                    label = row.label.resolve(),
                                    value = row.value.resolve(),
                                    status = row.status,
                                    detail = row.detail.resolve(),
                                )
                                if (rowIndex < section.rows.lastIndex) DetectorHairline()
                            }
                        }
                    }
                }
            }
        }
    }
}
