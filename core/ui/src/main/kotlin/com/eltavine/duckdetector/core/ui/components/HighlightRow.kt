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

package com.eltavine.duckdetector.core.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.shape.RoundedCornerShape
import io.github.xiaotong6666.uihelper.glasmio.GlasmioHighlightRow
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveIcon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.evidence.DetectionSeverity
import com.eltavine.duckdetector.core.evidence.InfoKind
import io.github.xiaotong6666.uihelper.adaptive.adaptiveInsetSurfaceColor
import com.eltavine.duckdetector.core.ui.model.HighlightItemModel
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import com.eltavine.duckdetector.core.ui.presentation.localizeDetectorCopy
import io.github.xiaotong6666.uihelper.adaptive.adaptiveSurfaceBackground
import io.github.xiaotong6666.uihelper.adaptive.adaptiveValue

@Composable
public fun HighlightRow(
    item: HighlightItemModel,
    modifier: Modifier = Modifier,
) {
    val appearance = rememberStatusAppearance(item.status)

    if (LocalUiMode.current == UiMode.Glasmio) {
        GlasmioHighlightRow(
            title = localizeDetectorCopy(item.title),
            detail = localizeDetectorCopy(item.detail),
            icon = appearance.icon,
            iconTint = appearance.iconTint,
            modifier = modifier,
            accessory = { CompactStatusBadge(item.status, Modifier.padding(top = 4.dp)) },
        )
        return
    }

    if (LocalUiMode.current == UiMode.Fluent) {
        val shape = RoundedCornerShape(4.dp)
        val isDark = MaterialTheme.colorScheme.background.luminance() < 0.5f
        val bgColor = when (item.status.severity) {
            DetectionSeverity.DANGER -> if (isDark) Color(0xFF392527) else Color(0xFFFCEAEA)
            DetectionSeverity.WARNING -> if (isDark) Color(0xFF35291E) else Color(0xFFFFF4E5)
            DetectionSeverity.ALL_CLEAR -> if (isDark) Color(0xFF1F3024) else Color(0xFFEBF7ED)
            DetectionSeverity.INFO -> if (item.status.infoKind == InfoKind.ERROR) {
                if (isDark) Color(0xFF392527) else Color(0xFFFCEAEA)
            } else {
                DuckTheme.palette.groupedInset
            }
        }
        Row(
            modifier = modifier
                .fillMaxWidth()
                .background(color = bgColor, shape = shape)
                .padding(horizontal = 12.dp, vertical = 9.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            AdaptiveIcon(
                imageVector = appearance.icon,
                contentDescription = null,
                tint = appearance.iconTint,
                modifier = Modifier.padding(top = 2.dp).size(15.dp),
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    WrapSafeText(
                        text = localizeDetectorCopy(item.title),
                        modifier = Modifier.weight(1f),
                        style = DuckTypography.CalloutEmphasized,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    CompactStatusBadge(status = item.status)
                }
                WrapSafeText(
                    text = localizeDetectorCopy(item.detail),
                    modifier = Modifier.fillMaxWidth(),
                    style = DuckTypography.PanelSupporting,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        return
    }

    Row(
        modifier = modifier
            .fillMaxWidth()
            .adaptiveSurfaceBackground(
                materialColor = DuckTheme.palette.groupedInset,
                materialShape = MaterialTheme.shapes.large,
                miuixColor = adaptiveInsetSurfaceColor(),
                miuixCornerRadius = 16.dp,
            )
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        AdaptiveIcon(
            imageVector = appearance.icon,
            contentDescription = null,
            tint = appearance.iconTint,
            modifier = Modifier
                .padding(top = 1.dp)
                .size(18.dp),
        )
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            WrapSafeText(
                text = item.title,
                modifier = Modifier.fillMaxWidth(),
                style = adaptiveValue(
                    material = DuckTypography.CalloutEmphasized,
                    miuix = DuckTypography.PanelTitle,
                ),
                color = MaterialTheme.colorScheme.onSurface,
            )
            WrapSafeText(
                text = item.detail,
                modifier = Modifier.fillMaxWidth(),
                style = DuckTypography.PanelSupporting,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            CompactStatusBadge(status = item.status, modifier = Modifier.padding(top = 4.dp))
        }
    }
}
