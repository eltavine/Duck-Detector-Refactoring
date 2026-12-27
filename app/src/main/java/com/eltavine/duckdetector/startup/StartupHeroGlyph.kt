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

package com.eltavine.duckdetector.startup

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.eltavine.duckdetector.core.designsystem.theme.ContinuousCornerShape
import com.eltavine.duckdetector.core.designsystem.theme.DuckTheme
import io.github.xiaotong6666.uihelper.adaptive.AdaptiveHeroGlyph
import io.github.xiaotong6666.uihelper.mode.LocalUiMode
import io.github.xiaotong6666.uihelper.mode.UiMode
import androidx.compose.ui.graphics.Color

private val HeroGlyphShape = ContinuousCornerShape(22.dp)

@Composable
internal fun StartupHeroGlyph(
    icon: ImageVector,
    modifier: Modifier = Modifier,
) {
    val miuix = LocalUiMode.current == UiMode.Miuix
    AdaptiveHeroGlyph(
        icon = icon,
        modifier = modifier,
        surfaceColor = if (miuix) Color.Unspecified else DuckTheme.palette.groupedSurface,
        shape = if (miuix) null else HeroGlyphShape,
        iconSize = if (miuix) 40.dp else 42.dp,
        tint = if (LocalUiMode.current == UiMode.Glasmio) MaterialTheme.colorScheme.primary else Color.Unspecified,
    )
}
