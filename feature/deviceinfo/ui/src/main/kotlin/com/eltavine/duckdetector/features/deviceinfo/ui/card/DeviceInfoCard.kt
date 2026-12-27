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

package com.eltavine.duckdetector.features.deviceinfo.ui.card

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.SettingsEthernet
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.core.ui.components.DetectorCardFrame
import com.eltavine.duckdetector.core.ui.components.DetectorFact
import com.eltavine.duckdetector.core.ui.components.DetectorFactPairsRow
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.DetectorSectionFrame
import com.eltavine.duckdetector.core.ui.components.DetectorSectionGroup
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.presentation.DetectorCopyScope
import com.eltavine.duckdetector.core.ui.presentation.LocalDetectorCopyScope
import com.eltavine.duckdetector.features.deviceinfo.domain.DeviceInfoSectionKind
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoCardCopy
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoCardModel
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoHeaderFactCopy
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoRowCopy
import com.eltavine.duckdetector.features.deviceinfo.presentation.model.DeviceInfoSectionCopy

@Composable
internal fun DeviceInfoCard(
    model: DeviceInfoCardModel,
    copy: DeviceInfoCardCopy,
    modifier: Modifier = Modifier,
) {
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
            leadingIcon = Icons.Rounded.PhoneAndroid,
            modifier = modifier,
            headerFacts = {
                DeviceInfoHeader(copy.headerFacts)
            },
        ) {
            DetectorSectionGroup {
                copy.sections.forEachIndexed { index, section ->
                    item {
                        DeviceInfoSection(
                            copy = section,
                            showDivider = index < copy.sections.lastIndex,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DeviceInfoHeader(
    facts: List<DeviceInfoHeaderFactCopy>,
) {
    val brand = facts.getOrNull(0) ?: return
    val model = facts.getOrNull(1) ?: return
    val android = facts.getOrNull(2) ?: return
    val sdk = facts.getOrNull(3) ?: return

    DetectorFactPairsRow(
        topStart = DetectorFact(label = brand.label.resolve(), value = brand.value.resolve()),
        bottomStart = DetectorFact(label = model.label.resolve(), value = model.value.resolve()),
        topEnd = DetectorFact(label = android.label.resolve(), value = android.value.resolve()),
        bottomEnd = DetectorFact(label = sdk.label.resolve(), value = sdk.value.resolve()),
    )
}

@Composable
private fun DeviceInfoSection(
    copy: DeviceInfoSectionCopy,
    showDivider: Boolean,
) {
    DetectorSectionFrame(
        title = copy.title.resolve(),
        icon = sectionIcon(copy.kind),
        showDivider = showDivider,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
            copy.rows.forEachIndexed { index, row ->
                DeviceInfoRow(row)
                if (index < copy.rows.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@Composable
private fun DeviceInfoRow(
    row: DeviceInfoRowCopy,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 12.dp),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        WrapSafeText(
            text = row.label.resolve(),
            modifier = Modifier.weight(0.34f),
            style = DuckTypography.Callout,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        WrapSafeText(
            text = row.value.resolve(),
            modifier = Modifier.weight(0.66f),
            style = DuckTypography.CalloutEmphasized.copy(
                fontFamily = if (row.detailMonospace) FontFamily.Monospace else DuckTypography.Callout.fontFamily,
            ),
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

private fun sectionIcon(
    kind: DeviceInfoSectionKind?,
): ImageVector {
    return when (kind) {
        DeviceInfoSectionKind.IDENTITY -> Icons.Rounded.Badge
        DeviceInfoSectionKind.BUILD -> Icons.Rounded.Dns
        DeviceInfoSectionKind.ANDROID -> Icons.Rounded.Android
        DeviceInfoSectionKind.RUNTIME -> Icons.Rounded.Memory
        DeviceInfoSectionKind.CONTEXT -> Icons.Rounded.SettingsEthernet
        null -> Icons.Rounded.Info
    }
}
