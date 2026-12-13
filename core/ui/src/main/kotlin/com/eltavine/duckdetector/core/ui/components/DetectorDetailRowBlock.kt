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

import androidx.compose.runtime.Composable
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.evidence.DetectorStatus
import com.eltavine.duckdetector.core.designsystem.theme.DuckStyle
import com.eltavine.duckdetector.core.designsystem.theme.LocalDuckStyle
import com.eltavine.duckdetector.core.ui.presentation.localizeDetectorCopy
import com.eltavine.duckdetector.core.ui.presentation.rememberStatusAppearance
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveDetailValueRow

@Composable
public fun DetectorDetailRowBlock(
    label: String,
    value: String,
    status: DetectorStatus,
    modifier: Modifier = Modifier,
    valueModifier: Modifier = Modifier,
    detail: String? = null,
    detailMonospace: Boolean = false,
    statusIcon: ImageVector? = null,
    verticalPadding: Dp = 8.dp,
) {
    val appearance = rememberStatusAppearance(status)
    val glass = LocalDuckStyle.current == DuckStyle.Glasmio
    AdaptiveDetailValueRow(
        label = localizeDetectorCopy(label),
        value = localizeDetectorCopy(value),
        icon = statusIcon ?: appearance.icon,
        iconTint = appearance.iconTint,
        modifier = modifier,
        valueModifier = valueModifier,
        // Detail text is the detector's original evidence/diagnostic output. Keep it verbatim so
        // field names, errno values, policy rules, and log fragments remain searchable.
        detail = detail,
        detailMonospace = detailMonospace,
        materialVerticalPadding = verticalPadding,
        materialLabelStyle = if (glass) MaterialTheme.typography.titleSmall else MaterialTheme.typography.labelMedium,
        materialValueStyle = if (glass) MaterialTheme.typography.bodyLarge else MaterialTheme.typography.bodyMedium,
        materialDetailStyle = MaterialTheme.typography.bodySmall,
    )
}
