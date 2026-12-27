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

package com.eltavine.duckdetector.features.networkrisk.ui.card

import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.Info
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.components.*
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskCardModel
import com.eltavine.duckdetector.features.networkrisk.presentation.model.NetworkRiskHeaderFact

@Composable
internal fun NetworkRiskDetectorCard(model: NetworkRiskCardModel, modifier: Modifier = Modifier) {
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
            leadingIcon = Icons.Rounded.Wifi,
            modifier = modifier,
            headerFacts = {
                if (copy.headerFacts.size == 4) {
                    val facts = copy.headerFacts.associateBy { it.fact }
                    val vpn = facts.getValue(NetworkRiskHeaderFact.VPN_TRANSPORT)
                    val proxy = facts.getValue(NetworkRiskHeaderFact.HTTP_PROXY)
                    val clients = facts.getValue(NetworkRiskHeaderFact.CLIENT_PACKAGES)
                    val tests = facts.getValue(NetworkRiskHeaderFact.ACTIVE_TESTS)
                    DetectorFactPairsRow(
                        topStart = DetectorFact(vpn.label.resolve(), vpn.value.resolve(), vpn.status),
                        bottomStart = DetectorFact(proxy.label.resolve(), proxy.value.resolve(), proxy.status),
                        topEnd = DetectorFact(clients.label.resolve(), clients.value.resolve(), clients.status),
                        bottomEnd = DetectorFact(tests.label.resolve(), tests.value.resolve(), tests.status),
                    )
                }
            },
        ) {
            DetectorSectionGroup {
                copy.sections.forEachIndexed { index, section ->
                    item(visible = section.rows.isNotEmpty()) {
                        DetectorSectionFrame(
                            stateKey = "networkrisk.${section.kind.key}",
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
