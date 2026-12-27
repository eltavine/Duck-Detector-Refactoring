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

package com.eltavine.duckdetector.features.dangerousapps.ui.card

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.VisibilityOff
import com.eltavine.duckdetector.core.ui.components.DuckIcon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import com.eltavine.duckdetector.core.designsystem.theme.DuckTypography
import com.eltavine.duckdetector.core.designsystem.theme.AdaptiveShapeTokens
import com.eltavine.duckdetector.core.ui.components.DetectorHairline
import com.eltavine.duckdetector.core.ui.components.WrapSafeText
import com.eltavine.duckdetector.core.ui.copy.resolve
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsHmaAlertCopy
import com.eltavine.duckdetector.features.dangerousapps.presentation.model.DangerousAppsPackageItemCopy
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode

@Composable
internal fun DangerousAppsHmaSection(
    alert: DangerousAppsHmaAlertCopy,
) {
    val critical = DuckTheme.palette.critical
    val isFluent = LocalUiMode.current == UiMode.Fluent
    if (isFluent) {
        Column(
            modifier = Modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 2.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    DuckIcon(
                        imageVector = Icons.Rounded.VisibilityOff,
                        contentDescription = null,
                        tint = critical,
                        modifier = Modifier.size(18.dp),
                    )
                    WrapSafeText(
                        text = alert.title.resolve(),
                        style = DuckTypography.Headline,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
                WrapSafeText(
                    text = alert.summary.resolve(),
                    modifier = Modifier.fillMaxWidth(),
                    style = DuckTypography.Footnote,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                alert.hiddenPackages.forEach { item ->
                    DangerousAppsHiddenPackageRow(item = item, isFluent = true)
                }
            }
        }
        return
    }
    val container = critical.copy(alpha = 0.08f)
    val iconBackground = critical.copy(alpha = 0.14f)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(color = container, shape = AdaptiveShapeTokens.CornerLarge)
            .padding(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .background(color = iconBackground, shape = AdaptiveShapeTokens.CornerMedium),
                contentAlignment = Alignment.Center,
            ) {
                DuckIcon(
                    imageVector = Icons.Rounded.VisibilityOff,
                    contentDescription = null,
                    tint = critical,
                    modifier = Modifier.size(20.dp),
                )
            }
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                WrapSafeText(
                    text = alert.title.resolve(),
                    style = DuckTypography.Headline,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                WrapSafeText(
                    text = alert.summary.resolve(),
                    style = DuckTypography.Footnote,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
            alert.hiddenPackages.forEachIndexed { index, item ->
                DangerousAppsHiddenPackageRow(item = item, isFluent = false)
                if (index < alert.hiddenPackages.lastIndex) {
                    DetectorHairline()
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DangerousAppsHiddenPackageRow(
    item: DangerousAppsPackageItemCopy,
    isFluent: Boolean,
) {
    val subCardShape = AdaptiveShapeTokens.CornerMedium
    val rowModifier = if (isFluent) {
        Modifier
            .fillMaxWidth()
            .background(color = MaterialTheme.colorScheme.surfaceContainer, shape = subCardShape)
            .border(1.dp, MaterialTheme.colorScheme.outline, subCardShape)
            .padding(horizontal = 12.dp, vertical = 10.dp)
    } else {
        Modifier
            .fillMaxWidth()
            .padding(vertical = 12.dp)
    }
    Column(
        modifier = rowModifier,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        WrapSafeText(
            text = item.appName.resolve(),
            style = DuckTypography.CalloutEmphasized,
            color = MaterialTheme.colorScheme.onSurface,
        )
        WrapSafeText(
            text = item.packageName.resolve(),
            style = DuckTypography.Footnote.copy(fontFamily = FontFamily.Monospace),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (isFluent) {
            if (item.methods.isNotEmpty()) {
                DetectorHairline(modifier = Modifier.padding(top = 2.dp))
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    item.methods.forEachIndexed { index, method ->
                        DangerousAppsMethodChip(
                            label = method.resolve(),
                            warningTone = true,
                        )
                        if (index < item.methods.lastIndex) {
                            DetectorHairline()
                        }
                    }
                }
            }
        } else {
            FlowRow(
                modifier = Modifier.padding(top = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                item.methods.forEach { method ->
                    DangerousAppsMethodChip(
                        label = method.resolve(),
                        warningTone = true,
                    )
                }
            }
        }
    }
}
